
const $ = (id) => document.getElementById(id);
let current = null; // выбранный пресет (имя) или null
let dirty = false;  // есть несохранённые правки в редакторе
let selectSeq = 0;  // монотонный токен выбора: поздний ответ A не пишет форму, когда выбран B
let saving = false; // guard от повторного входа (Ctrl+S во время активного PUT)
let activating = false; // guard от повторного activate, пока летит POST
let authChanged = false; // пароль сменён: поллинг старыми кредами не шлём
let editorOriginalPayload = null; // последнее сохранённое состояние формы
let listenerData = null;          // последний GET /api/listeners для диалога
let listenerBusy = false;
let lastListenerInfo = '';
let lastListenerHint = '';
let revealedPw = null; // пароль, подставленный из ответа reveal и ещё не правленный
let pwReq = 0;         // токен запроса пароля: устаревший ответ не пишет в форму

const CSRF = {'X-Requested-With': 'naivepanel'}; // мутации без него сервер отбивает 403

async function jget(url, tries = 2) {
  // GET идемпотентен: при сетевом сбое (не HTTP-ошибке) — одна повторная
  // попытка через 800мс. Сглаживает transient-гонки сразу после рестарта панели.
  for (let i = 0; ; i++) {
    let r;
    try { r = await fetch(url); }
    catch (e) {
      if (i + 1 >= tries) throw e;
      await new Promise(res => setTimeout(res, 800));
      continue;
    }
    return handle(r);
  }
}
async function jpost(url, body) {
  const r = await fetch(url, {method:'POST',
    headers: {...CSRF, 'Content-Type':'application/json'},
    body: body ? JSON.stringify(body) : null});
  return handle(r);
}
async function jput(url, body) {
  const r = await fetch(url, {method:'PUT', headers:{...CSRF, 'Content-Type':'application/json'}, body:JSON.stringify(body)});
  return handle(r);
}
async function jdel(url) { const r = await fetch(url, {method:'DELETE', headers:CSRF}); return handle(r); }

// Сервер отдаёт технические английские abort(description). Наружу — понятная
// причина; незнакомое оставляем как есть, кроме общих подсказок по 401/403/429.
const ERROR_RU = {
  'cannot delete active preset': 'Активный пресет нельзя удалить — сначала переключитесь на другой.',
  'invalid name': 'Недопустимое имя пресета: латиница, цифры, _ - . (до 64 символов).',
  'name in body must match URL': 'Имя в форме не совпадает с именем пресета.',
  'too many concurrent checks, try later': 'Слишком много одновременных проверок. Подождите минуту.',
  'too many failed auth attempts, try later': 'Слишком много неудачных попыток входа. Подождите минуту.',
  'panel is exposed without a password — set one (install.sh --with-auth) first':
    'Панель открыта в сеть без пароля. Сначала задайте пароль (install.sh --with-auth).',
  'host not allowed (see NAIVEPANEL_HOSTS)': 'Адрес панели не разрешён. Проверьте NAIVEPANEL_HOSTS.',
  'extension is not in the catalog of this release': 'Этого расширения нет в каталоге текущего релиза.',
  'extension is already installed': 'Расширение уже установлено.',
  'extension is not installed': 'Расширение не установлено.',
  'extension install or remove needs a released vX.Y.Z build':
    'Установка и удаление расширений доступны в релизной сборке vX.Y.Z.',
  'expected a JSON body {"install": ["extension", …], "remove": ["extension", …]}':
    'Нужны списки расширений: {"install": […], "remove": […]}',
};

// --- Расширения ---------------------------------------------------------------
// Ядро панели — NaiveProxy и сама панель. Всё, что меняет роутер или другое ПО,
// — расширения panel/ext_<id>.py (docs/EXTENSIONS.md): их скрипты (static/
// ext_<id>.js) шаблон подключает после app.js, и каждый получает API ядра через
// NaivePanel.ext(). Сломанное расширение не должно ронять панель: его ошибка
// уходит в консоль и одним тостом, ядро работает дальше.
const EXT_ERRORS = [];              // {id, map, fn}: технические ключи → русский текст
const EXT_HOOKS = {refresh: [], offline: []};   // хуки расширений: {id, title, fn}
const EXT_OPENERS = new Map();      // id → guarded open-fn диалога расширения (для хаба)
let EXT_OPENED_ID = null;           // id диалога, открытого из хаба: вернуть фокус на кнопку-название
const EXT_FAILED = new Set();       // кому тост об ошибке уже показали (по одному на сессию)

function extFailed(id, title, err) {
  console.error('[ext ' + id + ']', err);
  if (EXT_FAILED.has(id)) return;
  EXT_FAILED.add(id);
  flash('Расширение «' + (title || id) + '» работает с ошибкой', false);
}

// Ошибки расширений: точный ключ из errors либо разбор префиксных сообщений.
// ruError спрашивает это последним: расширение переводит только то, что ядро
// само не распознало, и не может перехватить ошибку ядра. Сломанный переводчик
// одного расширения не должен ломать показ любой ошибки.
function extErrorText(msg) {
  if (typeof msg !== 'string') return '';
  for (const ext of EXT_ERRORS) {
    try {
      // собственное свойство: для «constructor»/«toString» иначе вернулся бы Object.prototype
      if (Object.prototype.hasOwnProperty.call(ext.map, msg) && typeof ext.map[msg] === 'string'
          && ext.map[msg]) return ext.map[msg];
      const text = ext.fn ? ext.fn(msg) : '';
      if (typeof text === 'string' && text) return text;
    } catch (e) {
      console.error('[ext ' + ext.id + '] error translator failed', e);
    }
  }
  return '';
}

function extEmit(event, arg) {
  for (const hook of EXT_HOOKS[event]) hook.fn(arg);
}

// Регистрация расширения. Возвращает замороженный handle — единственное, что
// расширению положено знать о ядре (контракт api 2, docs/EXTENSIONS.md).
function NaivePanelExt(def) {
  const id = def && def.id, title = (def && def.title) || id;
  if (typeof id !== 'string' || !/^[a-z0-9]+$/.test(id))
    throw new Error('NaivePanel.ext: id must match [a-z0-9]+');
  const mine = [];                  // действия этой регистрации — снять, если setup упадёт
  let dead = false;                 // setup уже упало: расширению больше ничего не положено
  const alive = () => {
    if (dead) throw new Error('NaivePanel.ext: setup of "' + id + '" failed — the extension is off');
  };
  // действия и хуки расширения — под страховкой: исключение или отказ промиса
  // не должен уходить необработанным
  const guarded = (fn) => (arg) => {
    try {
      const out = fn(arg);
      if (out && typeof out.catch === 'function') out.catch((e) => extFailed(id, title, e));
      return out;
    } catch (e) { extFailed(id, title, e); }
  };
  const base = '/api/ext/' + id;
  const NP = Object.freeze({
    id,
    url: (path) => base + path,     // '/api/ext/<id>' + path — запросы расширения
    $, esc: escapeHtml, jget, jpost, jput, jdel,
    askConfirm, flash, announce, humanError,
    isOffline: () => offline,
    skipCloseOnTab,
    // слот остался один — dialogs (в конец body): карточки в «Обзор»/«Систему»
    // расширения больше не вставляют
    mount(slot, html) {
      alive();
      if (slot !== 'dialogs')
        throw new Error('NaivePanel.ext: unknown slot "' + slot + '"');
      const host = document.querySelector('[data-ext-slot="' + slot + '"]');
      if (!host) throw new Error('NaivePanel.ext: unknown slot "' + slot + '"');
      host.insertAdjacentHTML('beforeend', html);
      return host;
    },
    // функция открытия собственного диалога расширения: без неё кнопка-название
    // расширения в хабе остаётся выключенной
    open(fn) {
      alive();
      if (typeof fn !== 'function')
        throw new Error('NaivePanel.ext: open requires a function');
      if (EXT_OPENERS.has(id))
        throw new Error('NaivePanel.ext: open is already registered for "' + id + '"');
      EXT_OPENERS.set(id, guarded(fn));
      extNotifyOpeners();
    },
    // data-action расширения: тот же делегированный клик, что у ядра (nonce-CSP)
    action(name, fn) {
      alive();
      if (typeof name !== 'string' || !/^[a-z][A-Za-z0-9]*$/.test(name) || typeof fn !== 'function')
        throw new Error('NaivePanel.ext: bad action "' + name + '"');
      if (Object.prototype.hasOwnProperty.call(ACTIONS, name))
        throw new Error('NaivePanel.ext: action "' + name + '" is already taken');
      ACTIONS[name] = guarded(fn);
      mine.push(name);
    },
    // refresh — после полного обновления данных (обновите своё); offline —
    // связь с панелью пропала/вернулась (аргумент — новое состояние)
    on(event, fn) {
      alive();
      if (!(event in EXT_HOOKS) || typeof fn !== 'function')
        throw new Error('NaivePanel.ext: unknown hook "' + event + '"');
      EXT_HOOKS[event].push({id, title, fn: guarded(fn)});
    },
  });
  EXT_ERRORS.push({id, map: def.errors || {}, fn: def.error || null});
  // setup упало (синхронно или отказом промиса): подключилось наполовину —
  // снимаем всё, что расширение успело зарегистрировать, и закрываем handle
  const rollback = () => {
    dead = true;
    for (const list of Object.values(EXT_HOOKS)) {
      for (let i = list.length - 1; i >= 0; i--) if (list[i].id === id) list.splice(i, 1);
    }
    mine.forEach((name) => { delete ACTIONS[name]; });
    EXT_OPENERS.delete(id);
    extNotifyOpeners();
    // не pop(): пока ждали async setup, могли зарегистрироваться другие
    const at = EXT_ERRORS.findIndex((e) => e.id === id);
    if (at >= 0) EXT_ERRORS.splice(at, 1);
  };
  if (typeof def.setup === 'function') {
    try {
      const out = def.setup(NP);
      // async setup: вернуть промис — отказ промиса ждёт та же участь, что выброс
      if (out && typeof out.catch === 'function')
        out.catch((e) => { rollback(); extFailed(id, title, e); });
    } catch (e) {
      rollback();
      extFailed(id, title, e);
    }
  }
  return NP;
}

function extNotifyOpeners() {
  // хаб включает кнопку-название по EXT_OPENERS: смена реестра перерисовывает его
  if (typeof extRefreshHub === 'function') extRefreshHub();
}

function extOpen(id) {
  const fn = EXT_OPENERS.get(id);
  if (!fn) return undefined;
  EXT_OPENED_ID = id;
  return fn();
}

const NaivePanel = Object.freeze({ext: NaivePanelExt});

// --- Расширения: что стоит и что можно поставить -----------------------------
// Раздел «Расширения» рисуется по /api/extensions: один список, включённые
// сверху, переключатель в строке и общая «Применить» внизу. Локальные
// переключения копятся в extToggles до применения; установка, обновление и
// удаление идут установщиком текущего релиза одним запуском (--ext-only) —
// он сверяет подпись наборов и в конце перезапускает панель. Итог операции
// закрывает уже перезапущенная панель, поэтому вкладка помнит в sessionStorage,
// что запустила: после переподключения она видит результат и перезагружает
// страницу — у поставленного расширения появляются свои скрипт и стили.
let extData = null;               // последний GET /api/extensions
let extRendered = '';             // чем отрисован #extList: без изменений не перерисовывать
let extBusy = false;              // летит POST /api/extensions/apply
let extTimer = null;              // опрос, пока идёт запущенная отсюда операция
const extToggles = new Map();     // id → желаемое вкл/выкл, пока отличается от серверного
const EXT_OP_KEY = 'np.ext-op';             // {op, id, title, started, at}
const EXT_RESULT_KEY = 'np.ext-op-result';  // итог после reload

function extStore(key, value) {
  try {
    if (value === undefined) return JSON.parse(sessionStorage.getItem(key) || 'null');
    sessionStorage.setItem(key, JSON.stringify(value));
  } catch (e) { /* приватный режим или квота — обойдёмся без памяти */ }
  return null;
}
function extForget(key) { try { sessionStorage.removeItem(key); } catch (e) {} }

function extRunning() {
  return !!(extData && extData.operation && extData.operation.phase === 'running');
}

function extTitle(id, d) {
  const src = d || extData;
  const all = ((src && src.installed) || []).concat((src && src.available) || []);
  const e = all.find((x) => x.id === id);
  return (e && e.title) || id;
}

// Название расширения — и есть кнопка открытия его диалога: отдельной «Открыть»
// нет. Только у установленного: включена при state=ok и зарегистрированном
// opener (NP.open), иначе выключена и объясняет причину в title. У не
// установленного название — обычный текст (не мёртвая кнопка).
function extTitleButton(e, title, locked) {
  const open = e.state === 'ok' && EXT_OPENERS.has(e.id);
  const tip = e.state === 'error' ? 'Не загрузилось: ошибка — причину видно в строке состояния'
    : e.state === 'incompatible' ? 'Не загрузилось: не подходит к этой версии панели'
    : !open ? 'У расширения нет открываемого окна'
    : 'Открыть расширение «' + title + '»';
  const on = open && !locked;
  return '<button type="button" class="ghost ext-title"'
    + (open ? ' data-action="extOpen" data-arg="' + escapeHtml(e.id) + '"' : '')
    + ' title="' + escapeHtml(tip) + '"' + (on ? '' : ' disabled') + '>'
    + escapeHtml(title) + '</button>';
}

// Мета строки: id версия, состояние, пометка обновления (акцентом) и
// «Требуется: …». Всё динамическое — через escapeHtml.
function extMetaHtml(e, up) {
  const state = e.state === 'error' ? ' — не загружено: ошибка'
    : e.state === 'incompatible' ? ' — не загружено: не подходит к этой версии панели' : '';
  const bad = e.state === 'error' || e.state === 'incompatible';
  let html = '<span' + (bad ? ' class="ext-bad"' : '') + '>'
    + escapeHtml(e.id + (e.version ? ' ' + e.version : '')) + state;
  if (up) {
    const tip = up.version !== e.version
      ? 'Доступно обновление до версии ' + up.version + ' — применится кнопкой «Применить»'
      : 'Переустановка версии ' + up.version + ' — применится кнопкой «Применить»';
    html += ' <span class="ext-upd" title="' + escapeHtml(tip)
      + '">→ ' + escapeHtml(up.version) + '</span>';
  }
  html += '</span>';
  if (e.requires) html += '<span>Требуется: ' + escapeHtml(e.requires) + '</span>';
  return html;
}

function extRow(item, locked) {
  const e = item.e, title = e.title || e.id;
  const name = item.installed && item.desired ? extTitleButton(e, title, locked)
    : '<span class="ext-name">' + escapeHtml(title) + '</span>';
  const swTip = locked ? 'Недоступно, пока идёт операция или нет связи с панелью'
    : (item.desired ? 'Выключить расширение «' : 'Включить расширение «') + title + '»';
  return '<div class="ext-row' + (item.desired ? '' : ' is-off') + '"'
    + (e.error ? ' title="' + escapeHtml(e.error) + '"' : '') + '>'
    + '<div class="ext-main"><div class="ext-head">' + name + '</div>'
    + (e.summary ? '<p class="ext-summary">' + escapeHtml(e.summary) + '</p>' : '')
    + '<div class="ext-meta">' + extMetaHtml(e, item.desired ? item.update : null) + '</div></div>'
    + '<label class="ext-switch" title="' + escapeHtml(swTip) + '">'
    + '<input type="checkbox" role="switch" data-ext-toggle="' + escapeHtml(e.id) + '"'
    + ' aria-label="' + escapeHtml('Расширение «' + title + '»') + '"'
    + (item.desired ? ' checked' : '') + (locked ? ' disabled' : '') + '>'
    + '<span class="ext-track" aria-hidden="true"></span></label></div>';
}

// Установленные и доступные — один список; желаемое состояние по умолчанию
// равно серверному, переключатель кладёт отличие в extToggles.
function extItems(d) {
  const updates = new Map((d.updates || []).map((u) => [u.id, u]));
  const out = [];
  for (const e of d.installed || []) {
    const desired = extToggles.has(e.id) ? extToggles.get(e.id) : true;
    out.push({e, id: e.id, installed: true, update: updates.get(e.id) || null, desired});
  }
  for (const e of d.available || []) {
    const desired = extToggles.has(e.id) ? extToggles.get(e.id) : false;
    out.push({e, id: e.id, installed: false, update: null, desired});
  }
  return out;
}

function extPruneToggles(d) {
  const installed = new Set((d.installed || []).map((e) => e.id));
  const listed = new Set([...(d.installed || []), ...(d.available || [])].map((e) => e.id));
  for (const [id, on] of extToggles) {
    if (!listed.has(id) || on === installed.has(id)) extToggles.delete(id);
  }
}

// Что сделает «Применить»: install — поставить/обновить/переустановить,
// remove — выключить (снять файлы). Обновление включённого расширения — тоже
// изменение, даже без переключения.
function extChanges(d) {
  const ch = {install: [], remove: []};
  for (const it of extItems(d)) {
    const e = it.e, title = e.title || e.id;
    if (it.desired) {
      if (!it.installed) {
        ch.install.push({kind: 'install', id: e.id, title,
                         summary: e.summary || '', requires: e.requires || ''});
      } else if (it.update) {
        const up = it.update;
        ch.install.push({kind: up.version !== e.version ? 'update' : 'repair',
                         id: e.id, title, from: e.version || '', to: up.version || ''});
      }
    } else if (it.installed) {
      ch.remove.push({id: e.id, title});
    }
  }
  return ch;
}

function extApplyNote(ch) {
  const n = ch.install.length + ch.remove.length;
  const hasI = ch.install.length > 0, hasR = ch.remove.length > 0;
  if (hasI && hasR) return 'Установщик скачает подписанные наборы, снимет файлы выключенных расширений и один раз перезапустит панель.';
  if (hasI) return n === 1
    ? 'Установщик скачает подписанный набор и перезапустит панель.'
    : 'Установщик скачает подписанные наборы и один раз перезапустит панель.';
  return n === 1
    ? 'Установщик снимет файлы расширения и перезапустит панель.'
    : 'Установщик снимет файлы расширений и один раз перезапустит панель.';
}

function extTitlesHtml(list) {
  return list.map((c) => '<strong>«' + escapeHtml(c.title) + '»</strong>').join(', ');
}

function extApplySummary(ch) {
  const parts = [];
  const ins = ch.install.filter((c) => c.kind === 'install');
  const ups = ch.install.filter((c) => c.kind === 'update');
  const reps = ch.install.filter((c) => c.kind === 'repair');
  if (ins.length) parts.push('Будет установлено: ' + extTitlesHtml(ins));
  if (ups.length) parts.push('Будет обновлено: ' + ups.map((c) =>
    '<strong>«' + escapeHtml(c.title) + '»</strong> '
    + escapeHtml(c.from) + ' → ' + escapeHtml(c.to)).join(', '));
  if (reps.length) parts.push('Будет переустановлено: ' + extTitlesHtml(reps));
  if (ch.remove.length) parts.push('Будет выключено: ' + extTitlesHtml(ch.remove));
  return parts;
}

function extApplyInfoHtml(ch) {
  return extApplySummary(ch).join('<br>')
    + '<span class="note">' + escapeHtml(extApplyNote(ch)) + '</span>';
}

function extConfirmText(ch) {
  const total = ch.install.length + ch.remove.length;
  if (total === 1) {
    if (ch.install.length === 1) {
      const c = ch.install[0];
      const lines = [];
      if (c.kind === 'install') {
        lines.push('Установить расширение «' + c.title + '»?');
        if (c.summary) lines.push(c.summary);
        if (c.requires) lines.push('Требуется: ' + c.requires + '.');
      } else if (c.kind === 'update') {
        lines.push('Обновить расширение «' + c.title + '» до версии ' + c.to + '?');
      } else {
        lines.push('Переустановить расширение «' + c.title + '»?');
      }
      lines.push('Установщик скачает подписанный набор и перезапустит панель.');
      return lines.join('\n');
    }
    const c = ch.remove[0];
    return 'Выключить расширение «' + c.title + '»?\n'
      + 'Его функции исчезнут из панели, файлы расширения будут удалены. '
      + 'Включить можно снова переключателем.\n'
      + 'Установщик перезапустит панель.';
  }
  const lines = ['Применить изменения расширений?'];
  const ins = ch.install.filter((c) => c.kind === 'install');
  const ups = ch.install.filter((c) => c.kind === 'update');
  const reps = ch.install.filter((c) => c.kind === 'repair');
  if (ins.length) {
    lines.push('Установить:');
    for (const c of ins) {
      lines.push('«' + c.title + '»');
      if (c.summary) lines.push(c.summary);
      if (c.requires) lines.push('Требуется: ' + c.requires + '.');
    }
  }
  if (ups.length) {
    lines.push('Обновить:');
    for (const c of ups) lines.push('«' + c.title + '» → ' + c.to);
  }
  if (reps.length) {
    lines.push('Переустановить:');
    for (const c of reps) lines.push('«' + c.title + '»');
  }
  if (ch.remove.length) {
    lines.push('Выключить: ' + ch.remove.map((c) => '«' + c.title + '»').join(', '));
    lines.push((ch.remove.length > 1 ? 'Их' : 'Его')
      + ' функции исчезнут из панели, файлы будут удалены. Включить можно снова переключателем.');
  }
  lines.push(extApplyNote(ch));
  return lines.join('\n');
}

function extToggle(id, on) {
  if (!extData) return;
  const installed = new Set((extData.installed || []).map((e) => e.id));
  if (on === installed.has(id)) extToggles.delete(id);
  else extToggles.set(id, on);
  renderExtensions(extData);
}

// «Название», «Название» — по id из реестра (d — рисуемый ответ; без него — extData)
function extNames(ids, d) {
  return ids.map((id) => '«' + extTitle(id, d) + '»').join(', ');
}

// id операции: пакетная несёт список, запись до пакетных — один id
function extOpIds(op) {
  return (op.ids && op.ids.length) ? op.ids : [op.id];
}

function extOpError(op) {
  const m = /^installer exited with code (\d+)$/.exec(op.error || '');
  if (m) return 'установщик завершился с кодом ' + m[1] + '.';
  if (op.error === 'installer finished, but the extension files are not as expected')
    return 'установщик отработал, но файлы расширения не на месте.';
  if (op.error === 'interrupted by router reboot') return 'прервано перезагрузкой роутера.';
  return op.error || '';
}

function extOpText(op, d) {
  if (op.op === 'apply') {
    if (op.phase === 'running')
      return 'Применяю изменения расширений… Панель перезапустится, страница перезагрузится сама.';
    return 'Не удалось применить изменения расширений: '
      + (extOpError(op) || 'причина неизвестна');
  }
  const ids = extOpIds(op);
  const what = ids.length > 1 ? 'расширения ' + extNames(ids, d)
    : 'расширение «' + extTitle(op.id, d) + '»';
  if (op.phase === 'running') {
    return (op.op === 'install' ? 'Устанавливаю ' : 'Удаляю ') + what
      + '… Панель перезапустится, страница перезагрузится сама.';
  }
  return 'Не удалось ' + (op.op === 'install' ? 'установить' : 'удалить') + ' ' + what
    + ': ' + (extOpError(op) || 'причина неизвестна');
}

function extRefreshHub() {
  if (extData) renderExtensions(extData);
}

// Диалог расширения закрыт (закрытие/Esc/✕): вернуть фокус на кнопку-название
// расширения. Кнопку ищем заново: пока диалог был открыт, хаб мог
// перерисоваться (offline, loadExtensions), и прежний элемент уже вне DOM —
// нативный возврат фокуса браузера в этом случае даёт body.
function extRestoreOpenFocus(dlg) {
  if (!EXT_OPENED_ID || !dlg || dlg.tagName !== 'DIALOG'
      || typeof dlg.closest !== 'function'
      || !dlg.closest('[data-ext-slot="dialogs"]')) return;
  const id = EXT_OPENED_ID;
  EXT_OPENED_ID = null;
  const block = $('extBlock');
  const btn = block && block.querySelector(
    '[data-action="extOpen"][data-arg="' + id + '"]');
  if (btn && !btn.disabled) btn.focus();
}

function renderExtensions(d) {
  const openers = [...EXT_OPENERS.keys()].sort().join(',');
  extPruneToggles(d);
  const toggles = [...extToggles.entries()]
    .sort((a, b) => a[0].localeCompare(b[0]))
    .map(([id, on]) => id + (on ? '+' : '-')).join(',');
  const key = JSON.stringify(d) + (offline ? '+offline' : '') + (extBusy ? '+busy' : '')
    + '+open:' + openers + '+tog:' + toggles;
  if (key !== extRendered) {
    extRendered = key;
    // переключатель перерисовывает и переставляет строку: фокус возвращаем на
    // тот же input, а не на body
    const active = typeof document !== 'undefined' ? document.activeElement : null;
    const toggleId = active && active.dataset ? active.dataset.extToggle : '';
    const running = !!(d.operation && d.operation.phase === 'running');
    const locked = extBusy || running || offline;
    const changes = extChanges(d);
    const hasChanges = changes.install.length + changes.remove.length > 0;
    const items = extItems(d).sort((a, b) => Number(b.desired) - Number(a.desired));
    const listHtml = items.map((it) => extRow(it, locked)).join('');
    $('extList').innerHTML = listHtml;
    $('extLead').hidden = !items.length;
    $('extApplyBar').hidden = !items.length;
    $('extApplyInfo').innerHTML = hasChanges ? extApplyInfoHtml(changes) : 'Изменений нет';
    const btn = $('btnExtApply');
    btn.disabled = locked || !hasChanges;
    btn.title = locked ? 'Недоступно, пока идёт операция или нет связи с панелью'
      : hasChanges ? 'Применить изменения расширений одним запуском установщика'
      : 'Изменений нет';
    const cat = $('extCatalogError');
    cat.hidden = !d.catalog_error;
    if (d.catalog_error) {
      cat.textContent = 'Каталог расширений этого релиза не читается — поставить из панели нельзя.';
      cat.title = d.catalog_error;
    }
    // строка операции: идущая или последняя неудачная (с хвостом лога установщика)
    const op = d.operation, showOp = !!(op && op.phase !== 'done');
    const line = $('extOp'), log = $('extOpLog');
    line.hidden = !showOp;
    line.classList.toggle('ext-bad', !!(showOp && op.phase === 'failed'));
    if (showOp) line.textContent = extOpText(op, d);
    log.hidden = !(showOp && op.phase === 'failed' && op.log_tail);
    if (!log.hidden) log.textContent = op.log_tail;
    $('extBlock').hidden = !listHtml && !d.catalog_error && !showOp;
    if (toggleId) {
      const box = $('extList').querySelector('[data-ext-toggle="' + toggleId + '"]');
      if (box && !box.disabled) box.focus();
    }
  }
}

async function loadExtensions() {
  try { extData = await jget('/api/extensions'); }
  catch (e) { return false; }      // связи нет — список и строку операции не трогаем
  renderExtensions(extData);
  return true;
}

// Запущенная отсюда операция: дождаться результата. Панель перезапускается —
// опрос переживает обрыв связи и продолжается, пока она не вернётся.
function extWatch() {
  clearTimeout(extTimer);
  extTimer = setTimeout(async () => {
    // своего установщика ждём не дольше 20 минут (порог протухания в панели —
    // 15): недоступную панель не долбим бесконечно. Возраст считаем по своим
    // часам (at): часы роутера могут стоять на 1970 годе
    const mine = extStore(EXT_OP_KEY);
    if (mine && Date.now() - mine.at > 20 * 60 * 1000) extForget(EXT_OP_KEY);
    if (await loadExtensions()) extSyncOperation();
    if (extRunning() || extStore(EXT_OP_KEY)) extWatch();
  }, 2000);
}

function extSyncOperation() {
  const mine = extStore(EXT_OP_KEY), op = extData && extData.operation;
  if (!mine) return;
  if (!op || op.op !== mine.op || op.id !== mine.id || op.started !== mine.started) {
    extForget(EXT_OP_KEY);          // результата уже не будет (запись истекла) — не ждать зря
    return;
  }
  if (op.phase === 'running') return;
  extForget(EXT_OP_KEY);
  if (op.phase === 'done') {
    // названия — из памятки: тост показывается при загрузке страницы, до того,
    // как реестр расширений получен
    const res = {op: op.op, title: mine.title, titles: mine.titles || [mine.title]};
    for (const k of ['installed', 'updated', 'repaired', 'removed']) {
      if (mine[k]) res[k] = mine[k];
    }
    extStore(EXT_RESULT_KEY, res);
    location.reload();              // у расширения свои скрипт и стили — нужна свежая страница
  }
}

function extShowResult() {
  const done = extStore(EXT_RESULT_KEY);
  if (!done) return;
  extForget(EXT_RESULT_KEY);
  if (done.installed || done.updated || done.repaired || done.removed) {
    const parts = [];
    const add = (titles, one, many) => {
      if (!titles || !titles.length) return;
      const m = titles.length > 1;
      parts.push((m ? 'Расширения ' : 'Расширение ')
        + titles.map((t) => '«' + t + '»').join(', ') + ' ' + (m ? many : one));
    };
    add(done.installed, 'установлено', 'установлены');
    add(done.updated, 'обновлено', 'обновлены');
    add(done.repaired, 'переустановлено', 'переустановлены');
    add(done.removed, 'выключено', 'выключены');
    if (parts.length) { flash(parts.join('. '), true); return; }
  }
  // записи до apply — с одним названием или списком (старые вкладки/операции)
  const titles = done.titles || [done.title];
  const many = titles.length > 1;
  const what = (many ? 'Расширения ' : 'Расширение ')
    + titles.map((t) => '«' + t + '»').join(', ');
  flash(done.op === 'install'
    ? what + (many ? ' установлены' : ' установлено')
    : what + (many ? ' удалены' : ' удалено'), true);
}

async function extApply() {
  if (!extData) return;
  const ch = extChanges(extData);
  if (!ch.install.length && !ch.remove.length) return;
  if (!(await askConfirm(extConfirmText(ch),
                         {ok: 'Применить', danger: ch.remove.length > 0}))) return;
  const titles = ch.install.map((c) => c.title).concat(ch.remove.map((c) => c.title));
  const base = {
    op: 'apply',
    title: titles.join(', '),
    titles,
    installed: ch.install.filter((c) => c.kind === 'install').map((c) => c.title),
    updated: ch.install.filter((c) => c.kind === 'update').map((c) => c.title),
    repaired: ch.install.filter((c) => c.kind === 'repair').map((c) => c.title),
    removed: ch.remove.map((c) => c.title),
    id: ch.install.concat(ch.remove).map((c) => c.id).join(','),
  };
  extBusy = true;
  renderExtensions(extData);
  try {
    const d = await jpost('/api/extensions/apply',
      {install: ch.install.map((c) => c.id), remove: ch.remove.map((c) => c.id)});
    extStore(EXT_OP_KEY, {...base, op: d.op || 'apply', id: d.id || base.id,
                          started: d.started_at, at: Date.now()});
    flash('Применяю изменения расширений…', true, 6000);
    extWatch();
  } catch (e) {
    flash(e.message, false);
  } finally {
    extBusy = false;
    await loadExtensions();
    const btn = $('btnExtApply');
    if (btn && !btn.disabled && typeof btn.focus === 'function') btn.focus();
  }
}

function ruError(msg, status) {
  if (typeof msg === 'string' && Object.prototype.hasOwnProperty.call(ERROR_RU, msg))
    return ERROR_RU[msg];
  const rollbackPrefix = 'preset rename failed; changes rolled back:';
  const incompletePrefix = 'preset rename failed; rollback incomplete:';
  if (typeof msg === 'string' && msg.startsWith(rollbackPrefix))
    return 'Не удалось применить изменения. Файлы и активный пресет восстановлены. '
      + msg.slice(rollbackPrefix.length).trim();
  if (typeof msg === 'string' && msg.startsWith(incompletePrefix))
    return 'Не удалось применить изменения; откат выполнен не полностью. '
      + 'Проверьте состояние панели и сервиса. ' + msg.slice(incompletePrefix.length).trim();
  if (typeof msg === 'string' && /^preset .+ not found$/.test(msg))
    return 'Пресет не найден — обновите список.';
  // имена в этих ответах — имена пресетов (NAME_RE), кавычки — repr Python
  if (typeof msg === 'string' && msg.startsWith('extension operation already in progress'))
    return 'С расширением уже идёт операция — дождитесь её конца.';
  // установщик расширения — тот же, что для обновления панели: его сбои при
  // запуске (до появления лога) объясняем здесь
  if (typeof msg === 'string' && msg.startsWith('cannot download install.sh'))
    return 'Не удалось скачать установщик текущего релиза — проверьте доступ к GitHub. ('
      + msg.slice('cannot download install.sh'.length).trim() + ')';
  if (typeof msg === 'string' && msg.startsWith('cannot prepare installer'))
    return 'Не удалось подготовить установщик: ' + msg.slice('cannot prepare installer'.length).trim();
  if (typeof msg === 'string' && msg.startsWith('cannot spawn installer'))
    return 'Не удалось запустить установщик: ' + msg.slice('cannot spawn installer'.length).trim();
  // пакет расширений отказывает целиком и называет виновного
  const extOne = typeof msg === 'string'
    && /^extension '([a-z0-9]+)' (is not in the catalog of this release|is already installed|is not installed)$/.exec(msg);
  if (extOne) {
    const why = {'is not in the catalog of this release': 'нет в каталоге текущего релиза',
                 'is already installed': 'уже установлено',
                 'is not installed': 'не установлено'}[extOne[2]];
    return 'Расширение «' + extOne[1] + '» ' + why + '.';
  }
  const extBoth = typeof msg === 'string'
    && /^extension '([a-z0-9]+)' is in both install and remove$/.exec(msg);
  if (extBoth) return 'Расширение «' + extBoth[1] + '» нельзя одновременно установить и выключить.';
  if (msg === 'expected a JSON body {"ids": ["extension", …]}')
    return 'Нужен список расширений: {"ids": […]}';
  if (typeof msg === 'string' && /^preset '.+' already exists$/.test(msg))
    return 'Пресет с таким именем уже есть.';
  if (typeof msg === 'string' && /^name '.+' is reserved$/.test(msg))
    return 'Это имя занято служебными адресами панели (export, import).';
  if (status === 401) return 'Неверный пароль. Войдите заново.';
  if (status === 403) return 'Доступ запрещён.';
  if (status === 429) return 'Слишком много запросов. Попробуйте позже.';
  // расширения — последними: переводится только то, что ядро само не распознало
  return extErrorText(msg) || msg || ('HTTP ' + status);
}

// fetch() бросает «Failed to fetch»/«Load failed» без HTTP-статуса — это
// сетевой обрыв, а не текст сервера.
function humanError(err) {
  // Нормализуем только сетевой фрагмент: префикс действия («Не удалось
  // отправить команду: …») сохраняется и остаётся понятным пользователю.
  const NET_ERROR_RE = /(Failed to fetch|NetworkError(?: when attempting to fetch resource\.?)?|Load failed|Network request failed)/i;
  const msg = String((err && err.message) || err || '').trim();
  if (!NET_ERROR_RE.test(msg)) return msg;
  const cleaned = msg.replace(NET_ERROR_RE, 'нет связи с панелью');
  return /^нет связи с панелью$/i.test(cleaned) ? 'Нет связи с панелью' : cleaned;
}

async function handle(r) {
  const txt = await r.text();
  let data; try { data = JSON.parse(txt); } catch { data = {raw:txt}; }
  if (!r.ok) {
    const raw = data.error || data.description || data.message || data.raw || ('HTTP ' + r.status);
    const err = new Error(ruError(raw, r.status));
    err.httpStatus = r.status;
    throw err;
  }
  return data;
}

// Единый SVG-набор иконок (UX-06): 16×16, stroke=currentColor, w2.
// Разнородные Unicode-глифы (кресты, стрелки, цепочка, солнце/луна)
// заменены этим набором.
const IC = {
  x: '<svg class="ic" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><path d="M4 4l8 8M12 4l-8 8"/></svg>',
  arrow: '<svg class="ic" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 8h10M9 4l4 4-4 4"/></svg>',
  copy: '<svg class="ic" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="2" stroke-linejoin="round" aria-hidden="true"><rect x="5.5" y="5.5" width="7.5" height="7.5" rx="1.5"/><path d="M10.5 3H4.5A1.5 1.5 0 0 0 3 4.5v6"/></svg>',
  up: '<svg class="ic" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M8 13V3M4 7l4-4 4 4"/></svg>',
  down: '<svg class="ic" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M8 3v10M4 9l4 4 4-4"/></svg>',
  link: '<svg class="ic" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M6.5 9.5l3-3"/><path d="M5.5 7L4 5.5a2.6 2.6 0 0 1 3.7-3.7L9.2 3.3"/><path d="M10.5 9l1.5 1.5a2.6 2.6 0 0 1-3.7 3.7L6.8 12.7"/></svg>',
  sun: '<svg class="ic" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><circle cx="8" cy="8" r="3"/><path d="M8 1.2v1.6M8 13.2v1.6M1.2 8h1.6M13.2 8h1.6M3.2 3.2l1.1 1.1M11.7 11.7l1.1 1.1M12.8 3.2l-1.1 1.1M4.3 11.7l-1.1 1.1"/></svg>',
  moon: '<svg class="ic" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="2" stroke-linejoin="round" aria-hidden="true"><path d="M13.5 9.8A6.2 6.2 0 0 1 6.2 2.5a6.2 6.2 0 1 0 7.3 7.3z"/></svg>',
  more: '<svg class="ic" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" aria-hidden="true"><path d="M8 3.2h.01M8 8h.01M8 12.8h.01"/></svg>',
  empty: '<svg class="ic" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="2.2" y="3.2" width="11.6" height="9.6" rx="2"/><path d="M5 8h6M8 5v6"/></svg>',
  search: '<svg class="ic" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><circle cx="7" cy="7" r="4.5"/><path d="M10.5 10.5L14 14"/></svg>',
  // «глаз» данных пресетов: показано (действие — скрыть) / скрыто (показать)
  eye: '<svg class="ic" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M1.5 8s2.5-4.5 6.5-4.5 6.5 4.5 6.5 4.5-2.5 4.5-6.5 4.5-6.5-4.5-6.5-4.5z"/><circle cx="8" cy="8" r="2.2"/></svg>',
  eyeOff: '<svg class="ic" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M1.5 8s2.5-4.5 6.5-4.5 6.5 4.5 6.5 4.5-2.5 4.5-6.5 4.5-6.5-4.5-6.5-4.5z"/><path d="M2.8 13.2L13.2 2.8"/></svg>',
};

// Сообщение видно toast'ом (клик — закрыть), а #msg — visually-hidden
// aria-live для скринридера. Ошибки держим дольше: их успевают прочитать.
function flash(msg, ok, ms) {
  msg = humanError(msg);
  $('msg').textContent = msg;
  if (!msg) return;
  const box = $('toasts');
  const t = document.createElement('div');
  t.className = 'toast ' + (ok ? 'ok' : 'err');
  t.textContent = msg;
  // закрывается и с клавиатуры: настоящая кнопка, а не только клик по тосту
  const x = document.createElement('button');
  x.className = 'toast-x';
  x.type = 'button';
  x.setAttribute('aria-label', 'Закрыть уведомление');
  x.innerHTML = IC.x;
  t.appendChild(x);
  t.onclick = (e) => { if (e.target === t) t.remove(); };  // клик по тексту тоже закрывает
  x.onclick = () => t.remove();
  box.appendChild(t);
  while (box.children.length > 4) box.firstChild.remove();
  setTimeout(() => t.remove(), ms || (ok ? 5000 : 9000));
}

function flashAfterReload(msg, ok) {
  if (!msg) return;
  try { sessionStorage.setItem('npFlashAfterReload', JSON.stringify({msg, ok: !!ok})); }
  catch (e) { /* приватный режим / запрет storage */ }
}

// --- Тема: data-theme выставлен bootstrap-скриптом (localStorage или
// системная), клик фиксирует выбор в localStorage. ---------------------
const THEME_KEY = 'naivepanel-theme';
function effTheme() {
  const t = document.documentElement.dataset.theme;
  if (t) return t;
  return matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark';
}
function setThemeBtn(theme) {
  const b = $('themeToggle');
  b.innerHTML = theme === 'light' ? IC.moon : IC.sun;
  // доступное имя отражает целевое состояние, а не текущее (UX-03)
  b.setAttribute('aria-label',
    theme === 'light' ? 'Переключить на тёмную тему' : 'Переключить на светлую тему');
}
function toggleTheme() {
  const next = effTheme() === 'light' ? 'dark' : 'light';
  document.documentElement.dataset.theme = next;
  try { localStorage.setItem(THEME_KEY, next); } catch (e) { /* private mode */ }
  setThemeBtn(next);
}
setThemeBtn(effTheme());

// Следим за системной темой, пока пользователь не зафиксировал выбор.
matchMedia('(prefers-color-scheme: light)').addEventListener('change', (e) => {
  let stored = null;
  try { stored = localStorage.getItem(THEME_KEY); } catch (err) { /* private mode */ }
  if (!stored) {
    document.documentElement.dataset.theme = e.matches ? 'light' : 'dark';
    setThemeBtn(effTheme());
  }
});

// Высота шапки: sticky-табы и scroll-margin считаются от реальной высоты, а
// не от захардкоженных 53px — шрифт/перенос/зум меняют её. ResizeObserver —
// основной путь, resize — fallback для старых браузеров.
const HEADER = document.querySelector('header');
function syncHeaderHeight() {
  document.documentElement.style.setProperty('--hdr-h', HEADER.offsetHeight + 'px');
}
syncHeaderHeight();
if (window.ResizeObserver) new ResizeObserver(syncHeaderHeight).observe(HEADER);
else window.addEventListener('resize', syncHeaderHeight);

const VIEWS = ['overview', 'presets', 'diagnostics', 'system', 'settings', 'extensions'];
const LEGACY_VIEWS = {
  '#sec-overview':'overview', '#sec-diag':'diagnostics',
  '#sec-system':'system', '#sec-settings':'settings',
};
let activeView = 'overview';
let acceptedHash = location.hash || '#overview';
let navSeq = 0;

function parseRoute(hash) {
  if (hash.startsWith('#preset=')) {
    const raw = hash.slice('#preset='.length);
    try { return {view:'presets', preset:decodeURIComponent(raw)}; }
    catch (e) { return {view:'presets', preset:raw}; }
  }
  const name = hash.slice(1);
  return {view:LEGACY_VIEWS[hash] || (VIEWS.includes(name) ? name : 'overview'), preset:null};
}

function setHash(name) {
  acceptedHash = name ? '#preset='+encodeURIComponent(name) : '#presets';
  history.replaceState(null, '', acceptedHash);
}

// Представление открывается с начала. «instant»: html { scroll-behavior:smooth }
// иначе анимировал бы каждый переход. behavior:'instant' понимают не все движки:
// неизвестное значение enum бросает TypeError (см. scrollInstant ниже).
function scrollTopInstant() {
  try { window.scrollTo({top:0, left:0, behavior:'instant'}); }
  catch (e) { window.scrollTo(0, 0); }
}

// Узкая лента навигации: активная вкладка должна быть видна целиком.
// Двигаем только scrollLeft самой ленты — вертикальный скролл страницы не трогаем.
function revealNavLink(link) {
  const nav = $('secNav');
  if (!nav || !link || nav.scrollWidth <= nav.clientWidth) return;
  const lr = link.getBoundingClientRect();
  const nr = nav.getBoundingClientRect();
  if (lr.left < nr.left) nav.scrollLeft -= nr.left - lr.left + 8;
  else if (lr.right > nr.right) nav.scrollLeft += lr.right - nr.right + 8;
}

// focus — у пользовательской навигации и back/forward (queueSyncRoute): фокус
// получает заголовок представления. При начальной загрузке фокус и scroll не трогаем.
async function navigate(view, {focus = true, closeEditor = false, preserveHash = false} = {}) {
  if (!VIEWS.includes(view)) view = 'overview';
  const seq = ++navSeq;
  let closedName = null;
  if (closeEditor && isEditorOpen()) {
    if (!(await maybeDiscard())) {
      history.replaceState(null, '', acceptedHash);
      return false;
    }
    if (seq !== navSeq) return false;
    closedName = current;
    hideEditor();
    // подсветка «выбран» и aria-current строки не должны переживать редактор
    if (lastPresets.length) renderPresets(lastPresets);
  }
  if (seq !== navSeq) return false;
  const changed = closedName !== null || view !== activeView;
  activeView = view;
  document.querySelectorAll('[data-view-panel]').forEach(panel => {
    panel.hidden = panel.dataset.viewPanel !== view;
  });
  document.querySelectorAll('#secNav a[data-view]').forEach(link => {
    if (link.dataset.view === view) {
      link.setAttribute('aria-current', 'page');
      revealNavLink(link);
    } else link.removeAttribute('aria-current');
  });
  if (!preserveHash) {
    acceptedHash = '#' + view;
    history.replaceState(null, '', acceptedHash);
  }
  if (focus && changed) {
    // Возврат из редактора к списку — на строку того же пресета (как Esc/✕);
    // смена представления — на его заголовок (tabindex="-1").
    if (!(closedName && view === 'presets' && focusPresetRow(closedName))) {
      const title = document.querySelector('[data-view-panel="' + view + '"] [data-view-title]');
      if (title) title.focus({preventScroll:true});
      scrollTopInstant();
    }
  }
  return true;
}

// focus:true приходит только из queueSyncRoute — пользовательская навигация и
// back/forward. Deep link на пресет фокусируется сам (заголовок редактора в
// selectPreset), поэтому представление там фокус не забирает.
async function syncRoute({focus = false} = {}) {
  const requestedHash = location.hash;
  const route = parseRoute(requestedHash);
  const ok = await navigate(route.view, {
    focus:focus && !route.preset, closeEditor:!route.preset, preserveHash:!!route.preset,
  });
  if (!ok || requestedHash !== location.hash) return;
  if (route.preset) await selectPreset(route.preset, true);
  else {
    acceptedHash = '#' + route.view;
    history.replaceState(null, '', acceptedHash);
  }
}

let routeBusy = false;
let queuedRouteHash = null;
async function queueSyncRoute() {
  const hash = location.hash;
  if (routeBusy) {
    queuedRouteHash = hash;
    return;
  }
  routeBusy = true;
  try { await syncRoute({focus:true}); }
  finally {
    routeBusy = false;
    const queued = queuedRouteHash;
    queuedRouteHash = null;
    // popstate + hashchange для одного перехода не запускают второй dirty-guard.
    if (queued && queued !== hash && queued === location.hash) queueSyncRoute();
  }
}

function askConfirm(message, opts = {}) {
  const dlg = $('confirmDlg');
  if (dlg.open) return Promise.resolve(false); // повторный Escape — не переоткрываем
  $('confirmMsg').textContent = message;
  const ok = $('confirmOk');
  ok.textContent = opts.ok || 'OK';
  ok.className = opts.danger ? 'danger' : '';
  return new Promise(resolve => {
    dlg.addEventListener('close', () => resolve(dlg.returnValue === 'ok'), {once:true});
    dlg.returnValue = '';
    dlg.showModal();
  });
}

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

function openPassword() {
  $('pwForm').reset();
  $('pwMsg').textContent = '';
  ['pwCurrent','pwNew','pwRepeat'].forEach(id => { $(id).disabled = false; });
  const btn = $('btnPwSave');
  btn.disabled = false;
  btn.type = 'submit';
  btn.textContent = 'Сменить';
  btn.onclick = null;
  $('pwDlg').showModal();
  $('pwCurrent').focus();
}

async function changePassword(e) {
  e.preventDefault();
  const cur = $('pwCurrent').value, nw = $('pwNew').value;
  const msg = $('pwMsg');
  const bytes = new TextEncoder().encode(nw).length; // сервер считает байты
  if (!cur) { msg.textContent = 'введите текущий пароль'; return; }
  if (bytes < 8 || bytes > 72) { msg.textContent = 'длина — 8–72 байта'; return; }
  if (nw !== $('pwRepeat').value) { msg.textContent = 'пароли не совпадают'; return; }
  const btn = $('btnPwSave');
  btn.disabled = true;
  // Останавливаем поллинг до POST: старые креды не должны гоняться со сменой
  // и получить 401, который мог бы удалить только что выданную cookie.
  authChanged = true;
  msg.textContent = 'меняю…';
  try {
    await jpost('/api/password', {current: cur, new: nw});
    // Cookie уже стоит; reload не нужен — в Safari его блокирует системный
    // лист Passwords, и вкладка выглядит зависшей. Показываем успех явно.
    msg.textContent = 'Пароль изменён.';
    btn.textContent = 'Готово';
    btn.type = 'button';
    btn.disabled = false;
    btn.onclick = () => $('pwDlg').close();
    ['pwCurrent','pwNew','pwRepeat'].forEach(id => { $(id).disabled = true; });
    authChanged = false;
    refreshAll();
  } catch (err) {
    authChanged = false;
    msg.textContent = err.message;
    btn.disabled = false;
  }
}
$('pwForm').addEventListener('submit', changePassword);

async function maybeDiscard() {
  return !dirty || await askConfirm('Есть несохранённые изменения. Отбросить?',
                                     {ok:'Отбросить', danger:true});
}

async function refreshAll() {
  let st;
  try { st = await jget('/api/status'); }
  catch (e) {
    if (isConnError(e)) noteFail(true);
    if (!lastPresets.length) renderPresetsError(humanError(e));
    flash(e.message, false);
    return;
  }
  lastStatus = st;
  noteOk();
  // Шаблонный/render-сбой не должен ни поднимать offline, ни всплывать
  // unhandled rejection'ом: connectivity решает только запрос статуса.
  try {
    renderStatus(st);
    try { renderPresets(await jget('/api/configs')); }
    catch (e) {
      flash(e.message, false);
      if (!lastPresets.length) {
        renderPresetsError(humanError(e));
        // До загрузки фейловера не доходим: она перерисует пресеты и затрёт
        // error-state обычным «Пресетов пока нет» без retry.
        return;
      }
    }
    // Ждём фейловер: он перерисовывает пресеты. Без await его поздний
    // renderPresets стирал бы фокус, который del ставит после refreshAll.
    await loadFailover();
    loadSpark();
    loadLog();   // оставшиеся сами гасят свои сетевые ошибки
    // Реестр и итог запущенной операции: только при успешном чтении — сбой
    // сети не должен сбрасывать памятку операции по устаревшему extData.
    loadExtensions().then((ok) => { if (ok) extSyncOperation(); });
    extEmit('refresh');   // расширения перечитывают своё
  } catch (e) { flash(e.message, false); }
}

function fmtUptime(s) {
  if (s == null) return '—';
  const d = Math.floor(s/86400), h = Math.floor(s%86400/3600), m = Math.floor(s%3600/60);
  if (d) return d+'д '+h+'ч';
  if (h) return h+'ч '+m+'м';
  if (m) return m+'м '+(s%60)+'с';
  return s+'с';
}

let lastStatus = null;
let lastOkAt = 0;
let pollFails = 0;
let offline = false;
let retrying = false;
let lastStatusHtml = '';
let lastSvcHtml = '';
let lastSysHtml = '';
let lastNavStatusHtml = ''; // строка состояния в sidebar — innerHTML только при изменении
let lastStatusNoteHtml = ''; // заметка «Остановлен» — то же
let svcKey = '';
let svcBusy = false; // идёт POST /api/service — не перерисовывать кнопки включёнными
let e2eBusy = false; // идёт POST /api/e2e

// 502/503/504 — прокси/шлюз не достучался до панели: для пользователя это
// такой же обрыв, как Failed to fetch. 401/500 — «панель ответила», баннер не
// поднимаем: это ошибка доступа/сервера, а не отсутствие связи.
const CONN_ERROR_STATUSES = [502, 503, 504];
function isConnError(e) {
  return !e || !e.httpStatus || CONN_ERROR_STATUSES.includes(e.httpStatus);
}

// Высоту баннера меряем, а не хардкодим: на 320/360/375px текст переносится
// и фиксированные 64px накрывали контент/тосты.
function syncBannerHeight() {
  if (!offline) return;
  document.documentElement.style.setProperty(
    '--conn-banner-h', $('connBanner').offsetHeight + 'px');
}

// Offline-состояние: баннер появляется после двух сетевых сбоев подряд (или
// сразу, если упал refreshAll), прячется первым успешным ответом. Last data
// (lastStatus) не сбрасываем — кнопки и цифры должны пережить обрыв.
function setOffline(on) {
  if (on === offline) return;
  offline = on;
  $('connBanner').hidden = !on;
  document.body.classList.toggle('has-conn-banner', on);
  $('statusNote').hidden = on || !lastStatusNoteHtml;
  if (on) {
    const at = lastOkAt
      ? new Date(lastOkAt).toLocaleTimeString('ru-RU', {hour:'2-digit', minute:'2-digit'})
      : '';
    $('connText').textContent = 'Нет связи с панелью' + (at ? ' · последнее обновление ' + at : '');
    $('status').innerHTML = '<span class="off"><span class="dot off" aria-hidden="true"></span>Нет связи</span>';
    lastStatusHtml = '';
    // offline уже true: предикат в renderServiceButtons выключит кнопки и
    // заодно уведёт фокус с кнопки, которую сейчас скроет.
    renderServiceButtons(lastStatus || {}, true);
    syncBannerHeight();
  }
  extEmit('offline', on);   // расширения сами выключают свои контролы
  if (extData) renderExtensions(extData);   // менеджер расширений — по offline/online
  renderNavFlags();
}

function noteOk() {
  const wasOffline = offline;
  lastOkAt = Date.now();
  pollFails = 0;
  setOffline(false);
  // force только при восстановлении: ключ состояния мог не измениться, а
  // кнопки были выключены offline'ом.
  if (wasOffline) renderServiceButtons(lastStatus || {}, true);
  if (wasOffline) flash('Связь с панелью восстановлена', true);
  return wasOffline;
}

function noteFail(immediate) {
  pollFails++;
  if (immediate || pollFails >= 2) setOffline(true);
}

function renderPresetsError(msg) {
  const ul = $('presetList');
  ul.setAttribute('aria-busy', 'false');
  ul.innerHTML = '<li class="empty" aria-live="polite">' + IC.empty
    + '<b>Не удалось загрузить пресеты</b>'
    + '<span class="hint">' + escapeHtml(msg || 'нет связи с панелью') + '</span>'
    + '<button type="button" class="ghost" data-action="retry">Повторить</button></li>';
  // Кэш пресетов пуст: экспорт и фейловер без данных не показываем.
  syncEditorChrome();
}

async function retryAll() {
  if (retrying) return;
  retrying = true;
  const btns = [...document.querySelectorAll('[data-action="retry"]')];
  btns.forEach(b => { b.disabled = true; });
  try { await refreshAll(); }
  finally {
    retrying = false;
    btns.forEach(b => { if (b.isConnected) b.disabled = false; });
  }
}

// Догрузка только пресетов: статус уже получен, поэтому сетевой сбой здесь —
// не повод поднимать offline-баннер (иначе configs-only обрыв зацикливал бы
// recovery: poll → refreshAll → noteFail → баннер → poll ...).
async function refreshPresets() {
  try { renderPresets(await jget('/api/configs')); }
  catch (e) {
    flash(e.message, false);
    if (!lastPresets.length) {
      renderPresetsError(humanError(e));
      return;
    }
  }
}

// Состояние приходит из /api/status; 3-секундный поллинг не должен трогать
// кнопки без изменений (это сбрасывало бы фокус). init-скрипта может не быть —
// тогда действия остаются видимыми, но выключенными (title объясняет почему).
function renderServiceButtons(st, force) {
  const has = !!st.current;
  const init = st.init_present !== false;
  const running = !!st.active;
  const key = [running, has, init].join('|');
  if (!force && key === svcKey) return;
  svcKey = key;

  // stopped: главное действие — «Запуск»; running: главное — E2E.
  // (Start при running скрыт, но класс снимаем — на случай возврата.)
  $('btnStart').classList.toggle('ghost', running);
  $('btnE2e').classList.toggle('ghost', !running);

  // Если фокус стоял на кнопке, которую сейчас скроем или выключим (Start
  // после старта, Stop после остановки, E2E после остановки сервиса), уводим
  // его на следующее доступное действие, а не на body.
  const focused = document.activeElement;
  const keepFocus = !!(focused && focused.matches('[data-action="svc"], #btnE2e'));

  // Кнопки не «мертвые»: в каждом состоянии видно только применимое действие.
  // offline входит в disabled: пока баннер висит, in-flight svc/e2e finally
  // не должен вернуть кнопки в строй до реального восстановления связи.
  $('btnStart').hidden = running || !has;
  $('btnStop').hidden = !running;
  $('btnRestart').hidden = !running;
  $('btnStart').disabled = !init || svcBusy || offline;
  $('btnStop').disabled = !init || svcBusy || offline;
  $('btnRestart').disabled = !init || svcBusy || offline;
  $('btnE2e').disabled = !has || e2eBusy || offline || !running;

  if (keepFocus && (focused.hidden || focused.disabled)) {
    const next = [$('btnStop'), $('btnRestart'), $('btnStart'), $('btnE2e')]
      .find(b => b && !b.hidden && !b.disabled);
    if (next) next.focus();
  }

  const why = init ? '' : 'init-скрипт не найден';
  for (const b of [$('btnStart'), $('btnStop'), $('btnRestart')]) b.title = why;
}

// --- Локальный вход: общий listen для всех пресетов --------------------------

function renderListeners(st) {
  const l = (st && st.listeners) || {};
  const uris = Array.isArray(l.listen) ? l.listen : [];
  const text = uris.length ? uris.join(', ') : 'не настроен';
  const info = 'прокси слушает: ' + text;
  if (info !== lastListenerInfo) {
    $('listenerInfo').textContent = info;
    lastListenerInfo = info;
  }
  const hintEl = $('listenerHint');
  if (hintEl) {
    const hint = text;
    if (hint !== lastListenerHint) {
      // «Изменить адреса…» — кнопка рядом (#btnListenerEdit): диалог открывается
      // поверх редактора, несохранённые правки не теряются
      $('listenerHintText').textContent = hint;
      lastListenerHint = hint;
    }
  }
  const tips = [];
  if (Array.isArray(l.invalid) && l.invalid.length)
    tips.push('Недоступны на роутере: ' + l.invalid.join(', '));
  if (l.migration && l.migration.notice)
    tips.push('Есть миграционное уведомление — откройте «Изменить адреса…»');
  $('listenerInfo').title = tips.length ? tips.join('. ')
    : 'Общие адреса и порты прокси для всех пресетов';
}

function renderListenerBanner(st) {
  const l = (st && st.listeners) || {};
  const m = l.migration || {};
  const invalid = Array.isArray(l.invalid) ? l.invalid : [];
  const el = $('listenerBanner');
  if (!el) return;
  // Пропавший адрес важнее миграционного уведомления: с ним naive не
  // запустится, а фейловер не сможет переключить пресет. Миграционное
  // показываем, когда адрес снова в порядке.
  if (invalid.length) {
    $('listenerBannerText').textContent = 'Адрес прокси (listen) не найден на роутере: '
      + invalid.join(', ') + '. Naive с ним не запустится — уберите адрес или верните интерфейс.';
    $('btnListenerBannerSetup').textContent = 'Исправить адреса';
    $('btnListenerBannerAck').hidden = true;
    el.hidden = false;
    return;
  }
  $('btnListenerBannerSetup').textContent = 'Настроить адреса';
  $('btnListenerBannerAck').hidden = false;
  if (!m.notice) {
    el.hidden = true;
    return;
  }
  const uris = Array.isArray(l.listen) ? l.listen : [];
  const found = Array.isArray(m.found) ? m.found : [];
  const avail = found.filter(f => f.available && !f.overflow).map(f => f.uri);
  const unavail = found.filter(f => !f.available && !f.overflow).map(f => f.uri);
  const overflow = found.filter(f => f.overflow).map(f => f.uri);
  let text = 'Общий listen собран из текущего рабочего конфига: '
    + (uris.join(', ') || '—') + '.';
  if (avail.length) text += ' В других пресетах найдено: ' + avail.join(', ') + '.';
  if (unavail.length) text += ' Недоступно на роутере: ' + unavail.join(', ') + '.';
  if (overflow.length) text += ' Не включено из-за лимита: ' + overflow.join(', ') + '.';
  $('listenerBannerText').textContent = text;
  el.hidden = false;
}

async function ackListenerNotice() {
  try {
    await jput('/api/listeners', {ack_notice: true});
    await refreshAll();
  } catch (e) { flash(e.message, false); }
}

function listenerBinding(address, name, selected, idx, total) {
  const scheme = (selected && selected.scheme) || 'socks';
  const port = (selected && selected.port) || (scheme === 'http' ? 8080 : 1080);
  const checked = !!selected;
  const dis = checked ? '' : ' disabled';
  const label = escapeHtml(address) + (name ? ' (' + escapeHtml(name) + ')' : '')
    + (total > 1 ? ', привязка ' + (idx + 1) : '');
  return '<div class="listener-binding">'
    + '<select data-listener-scheme aria-label="Схема для ' + label + '"' + dis + '>'
    + '<option value="socks"' + (scheme === 'socks' ? ' selected' : '') + '>socks</option>'
    + '<option value="http"' + (scheme === 'http' ? ' selected' : '') + '>http</option>'
    + '</select>'
    + '<input type="number" data-listener-port min="1" max="65535" value="' + port
    + '" aria-label="Порт для ' + label + '"' + dis + '>'
    + '<button type="button" class="ghost iconbtn listener-del" data-listener-remove'
    + (checked && total > 1 ? '' : ' hidden')
    + ' aria-label="Убрать привязку: ' + label + '" title="Убрать">' + IC.x + '</button>'
    + '</div>';
}

function listenerGroup(iface, selectedRows) {
  const address = String(iface.address || '');
  const name = String(iface.name || '');
  const kind = String(iface.kind || '');
  const invalid = !iface.available;
  const checked = !!(Array.isArray(selectedRows) && selectedRows.length);
  const rows = checked ? selectedRows : [null];
  return '<div class="listener-group' + (invalid ? ' invalid' : '')
    + '" data-address="' + escapeHtml(address) + '" data-kind="' + escapeHtml(kind) + '">'
    + '<div class="listener-head">'
    + '<label class="chk"><input type="checkbox" data-listener-pick' + (checked ? ' checked' : '') + '>'
    + '<span class="laddr">' + escapeHtml(address) + '</span>'
    + (name ? '<span class="lname">(' + escapeHtml(name) + ')</span>' : '')
    + '</label>'
    + (invalid ? '<span class="lwarn" title="Адрес не найден на роутере">недоступен</span>' : '')
    + '</div>'
    + '<div class="listener-bindings">'
    + rows.map((row, i) => listenerBinding(address, name, row, i, rows.length)).join('')
    + '<button type="button" class="ghost quiet listener-add" data-listener-add'
    + (checked ? '' : ' hidden') + '>+ ещё порт/протокол'
    + '<span class="sr-only"> для ' + escapeHtml(address)
    + (name ? ' (' + escapeHtml(name) + ')' : '') + '</span></button>'
    + '</div></div>';
}

function updateListenerGroup(group) {
  if (!group) return;
  const pick = group.querySelector('[data-listener-pick]');
  const checked = !!(pick && pick.checked);
  const bindings = [...group.querySelectorAll('.listener-binding')];
  const addrEl = group.querySelector('.laddr');
  const nameEl = group.querySelector('.lname');
  const label = ((addrEl && addrEl.textContent) || group.dataset.address || '')
    + (nameEl ? ' ' + nameEl.textContent : '');
  bindings.forEach((b, i) => {
    for (const el of b.querySelectorAll('[data-listener-scheme],[data-listener-port]'))
      el.disabled = !checked;
    const schemeEl = b.querySelector('[data-listener-scheme]');
    const portEl = b.querySelector('[data-listener-port]');
    const suffix = bindings.length > 1 ? ', привязка ' + (i + 1) : '';
    if (schemeEl) schemeEl.setAttribute('aria-label', 'Схема для ' + label + suffix);
    if (portEl) portEl.setAttribute('aria-label', 'Порт для ' + label + suffix);
    const del = b.querySelector('[data-listener-remove]');
    if (del) {
      del.hidden = !checked || bindings.length <= 1;
      del.setAttribute('aria-label', 'Убрать привязку: ' + label + suffix);
    }
  });
  const add = group.querySelector('[data-listener-add]');
  if (add) add.hidden = !checked;
}

function renderListenerRows(data) {
  listenerData = data || {rows: [], interfaces: []};
  const ifaces = Array.isArray(listenerData.interfaces) ? listenerData.interfaces : [];
  const byAddr = new Map(ifaces.map(i => [i.address, i]));
  const selected = Array.isArray(listenerData.rows) ? listenerData.rows : [];
  const selectedByAddr = new Map();
  for (const row of selected) {
    const address = String(row.address || '');
    if (!selectedByAddr.has(address)) selectedByAddr.set(address, []);
    selectedByAddr.get(address).push(row);
  }
  const invalidSet = new Set(Array.isArray(listenerData.invalid) ? listenerData.invalid : []);
  const wildcardName = 'все интерфейсы, включая WAN';
  const main = [], adv = [];
  const pushGroup = (iface, rows) => {
    const html = listenerGroup(iface, rows);
    (iface.kind === 'advanced' || iface.kind === 'wan') ? adv.push(html) : main.push(html);
  };
  for (const [address, rows] of selectedByAddr) {
    const iface = byAddr.get(address) || {
      address,
      name: address === '0.0.0.0' ? wildcardName : '',
      kind: address === '0.0.0.0' ? 'wildcard' : 'invalid',
      available: !invalidSet.has(address),
    };
    pushGroup(iface, rows);
  }
  if (!selectedByAddr.has('0.0.0.0')) {
    pushGroup({address: '0.0.0.0', name: wildcardName,
               kind: 'wildcard', available: true}, null);
  }
  for (const iface of ifaces) {
    if (selectedByAddr.has(iface.address)) continue;
    if (iface.kind === 'loopback' || iface.kind === 'lan') pushGroup(iface, null);
    else if (iface.kind === 'advanced') pushGroup(iface, null);
    else if (iface.kind === 'wan' && $('listenerShowWan').checked)
      pushGroup(iface, null);
  }
  $('listenerRows').innerHTML = main.join('');
  $('listenerAdvancedRows').innerHTML = adv.join('');
  $('btnListenerDropMissing').hidden = !$('listenerDlg').querySelector('.listener-group.invalid');
}

function rerenderListenerRowsWithEdits() {
  renderListenerRows({...(listenerData || {}), rows: listenerRowsPayload()});
}

function listenerRowsPayload() {
  const out = [];
  for (const group of $('listenerDlg').querySelectorAll('.listener-group')) {
    const pick = group.querySelector('[data-listener-pick]');
    if (!pick || !pick.checked) continue;
    const address = group.dataset.address;
    for (const binding of group.querySelectorAll('.listener-binding')) {
      const scheme = binding.querySelector('[data-listener-scheme]').value;
      const port = parseInt(binding.querySelector('[data-listener-port]').value, 10);
      out.push({scheme, address, port});
    }
  }
  return out;
}

function nextListenerBinding(rows) {
  const list = Array.isArray(rows) ? rows : [];
  const schemes = list.map(r => r.scheme);
  let scheme = 'socks';
  if (!schemes.length) scheme = 'socks';
  else if (!schemes.includes('http')) scheme = 'http';
  else if (!schemes.includes('socks')) scheme = 'socks';
  else scheme = 'socks';
  const usedPorts = new Set(list.map(r => String(r.port)));
  let port = scheme === 'http' ? 8080 : 1080;
  while (usedPorts.has(String(port)) && port < 65535) port++;
  return {scheme, port};
}

function listenerBindingScheme(binding) {
  return binding.querySelector('[data-listener-scheme]').value;
}

function listenerBindingPort(binding) {
  return binding.querySelector('[data-listener-port]');
}

function samePortInheritedPort(nextScheme, currentRows, peerPort) {
  if (peerPort == null || peerPort === '') return null;
  const rows = Array.isArray(currentRows) ? currentRows : [];
  // Дополнительная привязка того же протокола на адресе — независимый порт;
  // синхронизируется только первая привязка протокола на адрес.
  if (rows.some(r => r.scheme === nextScheme)) return null;
  if (rows.some(r => String(r.port) === String(peerPort))) return null;
  return String(peerPort);
}

function listenerCheckedBindings() {
  const out = [];
  for (const group of $('listenerDlg').querySelectorAll('.listener-group')) {
    const pick = group.querySelector('[data-listener-pick]');
    if (!pick || !pick.checked) continue;
    for (const binding of group.querySelectorAll('.listener-binding'))
      out.push({group, binding});
  }
  return out;
}

function samePortPeers(sourceBinding) {
  const sourceGroup = sourceBinding.closest('.listener-group');
  const scheme = listenerBindingScheme(sourceBinding);
  // Одна (первая) привязка протокола на адрес: дополнительные same-scheme
  // привязки того же адреса остаются независимыми и не сталкиваются.
  const seenAddr = new Set([sourceGroup.dataset.address]);
  const peers = [];
  for (const {group, binding} of listenerCheckedBindings()) {
    if (binding === sourceBinding) continue;
    if (group.dataset.address === sourceGroup.dataset.address) continue;
    if (listenerBindingScheme(binding) !== scheme) continue;
    if (seenAddr.has(group.dataset.address)) continue;
    seenAddr.add(group.dataset.address);
    peers.push(binding);
  }
  return peers;
}

function applySamePortFrom(sourceBinding) {
  const value = listenerBindingPort(sourceBinding).value;
  for (const peer of samePortPeers(sourceBinding))
    listenerBindingPort(peer).value = value;
}

function syncSamePorts() {
  if (!$('listenerSamePort').checked) return;
  // Синхронизируем первую привязку каждого протокола на адрес; лишние
  // same-scheme привязки на том же адресе — независимые порты.
  const canonical = new Map();
  const seen = new Set();
  for (const {group, binding} of listenerCheckedBindings()) {
    const scheme = listenerBindingScheme(binding);
    if (!canonical.has(scheme)) canonical.set(scheme, listenerBindingPort(binding).value);
    const key = group.dataset.address + '|' + scheme;
    if (seen.has(key)) continue;
    seen.add(key);
    listenerBindingPort(binding).value = canonical.get(scheme);
  }
}

function addListenerBinding(group) {
  if (!group) return;
  const bindingsEl = group.querySelector('.listener-bindings');
  const addBtn = bindingsEl && bindingsEl.querySelector('[data-listener-add]');
  if (!bindingsEl || !addBtn) return;
  const current = [...bindingsEl.querySelectorAll('.listener-binding')].map(b => ({
    scheme: listenerBindingScheme(b),
    port: parseInt(listenerBindingPort(b).value, 10),
  }));
  const next = nextListenerBinding(current);
  const nameEl = group.querySelector('.lname');
  const name = nameEl ? nameEl.textContent.replace(/^\(|\)$/g, '') : '';
  addBtn.insertAdjacentHTML('beforebegin',
    listenerBinding(group.dataset.address, name, next, current.length, current.length + 1));
  const binding = addBtn.previousElementSibling;
  if (!binding) { updateListenerGroup(group); return; }
  if ($('listenerSamePort').checked) {
    const peer = listenerCheckedBindings().find(({group: g, binding: b}) =>
      g !== group && listenerBindingScheme(b) === next.scheme);
    const inherited = samePortInheritedPort(
      next.scheme, current, peer ? listenerBindingPort(peer.binding).value : null);
    if (inherited !== null) listenerBindingPort(binding).value = inherited;
  }
  updateListenerGroup(group);
  const portEl = binding.querySelector('[data-listener-port]');
  if (portEl) portEl.focus();
}

function removeListenerBinding(btn) {
  const binding = btn && btn.closest('.listener-binding');
  const group = btn && btn.closest('.listener-group');
  if (!binding || !group) return;
  binding.remove();
  updateListenerGroup(group);
  const next = group.querySelector('.listener-binding [data-listener-port]')
    || group.querySelector('[data-listener-pick]');
  if (next) next.focus();
}

async function openListenerDialog() {
  if (listenerBusy) return;
  try {
    const data = await jget('/api/listeners');
    renderListenerRows(data);
    $('listenerMsg').textContent = '';
    $('listenerDlg').showModal();
    $('listenerTitle').focus({preventScroll: true});
  } catch (e) { flash(e.message, false); }
}

// Ключ набора адресов: порядок строк в форме значения не имеет
function listenerKey(rows) {
  return (rows || []).map(r => r.scheme + '://' + r.address + ':' + r.port).sort().join(' ');
}

// Новый набор открывает прокси снаружи: 0.0.0.0 (все интерфейсы, включая
// WAN) или WAN-адрес на порту, которого не было в сохранённом наборе
function listenerOpensWan(rows, saved) {
  const before = new Set((saved || []).map(r => r.address + ':' + r.port));
  const wan = new Set((((listenerData || {}).interfaces) || [])
    .filter(i => i.kind === 'wan').map(i => i.address));
  return (rows || []).some(r => !before.has(r.address + ':' + r.port)
    && (r.address === '0.0.0.0' || wan.has(r.address)));
}

async function saveListeners() {
  if (listenerBusy) return;
  const rows = listenerRowsPayload();
  if (!rows.length) {
    $('listenerMsg').textContent = 'Выберите хотя бы один адрес';
    return;
  }
  const seen = new Set();
  for (const row of rows) {
    const key = row.address + ':' + row.port;
    if (seen.has(key)) {
      $('listenerMsg').textContent = 'Порт ' + row.port + ' для ' + row.address
        + ' указан дважды';
      return;
    }
    seen.add(key);
  }
  // Тот же набор, что уже сохранён: PUT переписал бы все пресеты и
  // перезапустил naive ради ничего
  const saved = (listenerData && listenerData.rows) || [];
  if (listenerKey(rows) === listenerKey(saved)) {
    $('listenerMsg').textContent = 'Изменений нет';
    return;
  }
  // Сохранение перезапускает работающий прокси — как активация другого
  // пресета, оно подтверждается; остановленный спросить не о чем
  if (lastStatus && lastStatus.active) {
    let msg = 'Общий listen изменится во всех пресетах. Прокси перезапустится, '
      + 'соединения оборвутся на несколько секунд.';
    if (listenerOpensWan(rows, saved))
      msg += '\nДобавлен адрес, доступный из интернета (WAN): прокси будет принимать соединения и извне.';
    if (!(await askConfirm(msg, {ok: 'Сохранить'}))) return;
  }
  listenerBusy = true;
  $('btnListenerSave').disabled = true;
  $('listenerMsg').textContent = 'Сохранение…';
  try {
    const d = await jput('/api/listeners', {rows});
    listenerData = d;
    $('listenerDlg').close();
    // restarted говорит сервер: без активного пресета меняются только файлы
    flash(d.pending_start
      ? 'Сохранено — применится при следующем запуске'
      : (d.restarted ? 'Сохранено, сервис перезапущен' : 'Сохранено'), true);
    await refreshAll();
  } catch (e) {
    $('listenerMsg').textContent = e.message;
  } finally {
    listenerBusy = false;
    $('btnListenerSave').disabled = false;
  }
}

function dropMissingListeners() {
  for (const group of $('listenerDlg').querySelectorAll('.listener-group.invalid')) {
    const pick = group.querySelector('[data-listener-pick]');
    if (pick) { pick.checked = false; pick.dispatchEvent(new Event('change', {bubbles: true})); }
  }
  $('btnListenerDropMissing').hidden = true;
}

// Бейдж раздела: короткая подпись видна на десктопе (sidebar всего 216px),
// полная уходит в title и .sr-only — она и есть добавка к доступному имени
// ссылки (на телефоне видна только точка). null — снять бейдж.
function navFlag(id, short, full) {
  const el = $(id);
  if (!el) return;
  el.hidden = !short;
  if (!short) return;
  el.title = full;
  el.querySelector('.nav-flag-txt').textContent = short;
  el.querySelector('.sr-only').textContent = ' — ' + full;
}

// Разделы знают о проблемах, а состояние прокси видно из любого раздела.
function renderNavFlags() {
  const st = lastStatus || {};
  const update = (upd && upd.available)
    || (nv && nv.latest && (nv.available || !(nv.tag || nv.version)));
  navFlag('navFlagSystem', update ? 'обновления' : null, 'есть обновления');
  const extPreview = upd && upd.available && upd.extensions;
  const extChanges = !!(extPreview
    && (((extPreview.new || []).length) || ((extPreview.updated || []).length)));
  navFlag('navFlagExtensions', extChanges ? 'расширения' : null,
          'в новом релизе есть расширения');
  const f = st.failover || {};
  const chain = Array.isArray(f.chain) ? f.chain : [];
  const outside = !!(st.current && f.enabled && chain.length > 0 && !chain.includes(st.current));
  // «пауза» — только у настроенного и работающего фейловера: выключенный
  // фейловер, остановленный прокси и свежая установка бейдж не зажигают
  const paused = !!(f.idle && f.enabled && chain.length > 0 && st.active);
  navFlag('navFlagPresets', outside ? 'вне цепочки' : (paused ? 'пауза' : null),
    outside ? 'активный пресет вне цепочки' : 'фейловер на паузе');
  const line = $('navStatus');
  if (!lastStatus && !offline) { line.hidden = true; return; }
  const name = st.current || '';
  const state = offline ? 'нет связи' : st.active ? 'Работает' : 'Остановлен';
  const html = '<span class="dot ' + (st.active && !offline ? 'on' : 'off') + '" aria-hidden="true"></span>'
    + '<span class="nav-status-txt">' + escapeHtml(state)
    + (st.active && name ? ' · ' + escapeHtml(name) : '') + '</span>';
  line.hidden = false;
  line.setAttribute('aria-label', 'Прокси: ' + state + (st.active && name ? ', пресет ' + name : ''));
  if (html !== lastNavStatusHtml) { line.innerHTML = html; lastNavStatusHtml = html; }
}

// «Остановлен» без причины и без перехода — тупик: причина, если панель её
// знает (watchdog), и путь к журналу. Разметка статическая, данных пользователя нет.
function stoppedNote(st) {
  if (!st || st.active) return '';
  return (st.watchdog && st.watchdog.tripped
    ? 'Прокси падал — автоперезапуск отключён после повторных сбоев. ' : '')
    + '<a href="#diagnostics">Открыть журнал</a>';
}

function renderStatus(st) {
  lastStatus = st;
  renderServiceButtons(st);
  renderListeners(st);
  renderListenerBanner(st);
  // смена активного пресета (в т.ч. автофейловером) отражается в списке пресетов
  if (st.current !== activeName) { activeName = st.current; foRerender(); }
  // а свежие цифры фейловера приходят в каждом статусе — обновляем строку,
  // не дожидаясь GET /api/failover (баг v0.13.0: «актив 1/3» висел после
  // автопереключения до перезагрузки страницы)
  if (st.failover) {
    const f = st.failover;
    const changed = !foEq(f.chain || [], foChainArr)
      || !!f.enabled !== foEnabled || !!f.auto_return !== foAutoReturn;
    if (!foBusy && changed) applyFailover(f);
    else {
      foLast = f;
      renderFoInfo(f);
    }
  }
  if (st.notify) {
    renderNotifyChip(st.notify.channel);
    // в строке статуса под заголовком — только живая очередь доставки
    $('ntInfo').textContent = st.notify.pending ? 'отложено: '+st.notify.pending : '';
  }
  if (st.auth) {
    $('btnPwChange').hidden = !st.auth.enabled;
    $('pwInfo').textContent = st.auth.enabled
      ? 'вход в панель защищён паролем'
      : 'вход в панель без пароля — задаётся при установке (install.sh --with-auth)';
    // «Выйти» осмысленен только при включённом auth
    $('btnLogout').hidden = !st.auth.enabled;
  }
  const dotOn = '<span class="dot on" aria-hidden="true"></span>', dotOff = '<span class="dot off" aria-hidden="true"></span>';
  // innerHTML трогаем только при изменении: 3-секундный поллинг с одинаковой
  // строкой дёргал aria-live="polite" и скринридер перечитывал статус.
  const statusHtml = st.active
    ? '<span class="on">' + dotOn + ' Работает</span>'
    : '<span class="off">' + dotOff + ' Остановлен</span>';
  if (statusHtml !== lastStatusHtml) {
    $('status').innerHTML = statusHtml;
    lastStatusHtml = statusHtml;
  }
  // офлайн-баннер («Нет связи») важнее заметки об остановке
  const note = stoppedNote(st);
  if (note !== lastStatusNoteHtml) { $('statusNote').innerHTML = note; lastStatusNoteHtml = note; }
  $('statusNote').hidden = offline || !note;
  renderActivePreset(st);
  const conn = st.connections;
  const connTip = 'ESTABLISHED на listen-портах активного пресета, включая локальный форвардер';
  // аптайм: серия текущего запуска + доступность 24ч/7д из журнала переходов;
  // (Nч) — если наблюдений меньше окна
  const us = st.uptime_stats;
  const fmtUpPct = (w) => w == null ? '—'
    : w.pct + '%' + (w.observed_s < 0.95*86400 ? ' ('+fmtSpan(w.observed_s)+')' : '');
  const upTip = 'текущий запуск процесса · доступность за 24ч/7д из журнала переходов'
    + (us && us.restarts_day ? '; рестартов за сутки: '+us.restarts_day : '');
  const upStreak = st.active ? fmtUptime(st.uptime) : '—';
  const upVal = '<span title="'+upTip+'">'+upStreak
    + (us == null ? '' : ' · '+fmtUpPct(us.day)+' / '+fmtUpPct(us.week))+'</span>';
  // «Обзор» — только рантайм прокси; панель-уровень (версия, watchdog)
  // живёт в карточке «Система»
  const rows = [
    ['аптайм', upVal],
    ['pid', st.active && st.pid != null ? String(st.pid) : '—'],
    ['соединений', conn ? '<span title="'+connTip+'">'+conn.established+'</span>' : '—'],
  ];
  const svcHtml = rows.map(([k, v]) =>
    '<div class="kv'+(k === 'аптайм' ? ' metric-uptime' : '')+'"><span>'+k+'</span><b>'+v+'</b></div>').join('');
  if (svcHtml !== lastSvcHtml) {
    $('svcinfo').innerHTML = svcHtml;
    $('ovBento').title = 'обновлено ' + new Date().toLocaleTimeString();
    lastSvcHtml = svcHtml;
  }
  const wdTip = 'панель сама поднимает прокси при падении; ↻N — рестартов с запуска панели';
  const wdVal = st.watchdog
    ? (st.watchdog.tripped ? 'выкл (флаппинг)'
       : st.watchdog.enabled ? 'вкл' + (st.watchdog.restarts ? ' · ↻'+st.watchdog.restarts : '')
       : 'выкл')
    : '—';
  const au = st.autoupdate;
  const auOn = !!(au && au.enabled);
  const auVal = au
    ? (auOn ? 'вкл' + (au.interval_h != null ? ' · ' + au.interval_h + 'ч' : '') : 'выкл')
    : '—';
  const auTip = auOn
    ? 'Автообновление панели и naive включено: проверка и установка новых версий'
      + (au.interval_h != null ? ' раз в ' + au.interval_h + ' ч' : '')
      + '; настраивается в «Настройках → Системные настройки»'
    : 'Автообновление выключено в «Настройках → Системные настройки» или после ручного отката';
  const sysRows = [
    ['версия', 'v'+escapeHtml(st.version || '?')],
    ['watchdog', '<span title="'+wdTip+'">'+wdVal+'</span>'],
    ['автообновление', '<span title="'+escapeHtml(auTip)+'">'+auVal+'</span>'],
  ];
  const sysHtml = sysRows.map(([k, v]) =>
    '<div class="kv"><span>'+k+'</span><b>'+v+'</b></div>').join('');
  if (sysHtml !== lastSysHtml) {
    $('sysinfo').innerHTML = sysHtml;
    lastSysHtml = sysHtml;
  }
  renderRuntime(st);
  renderEditorChrome();
  renderNavFlags();
}

// --- Рантайм: панель работает, но может не пережить рестарт -------------------
// /api/status → runtime: {state: ok|broken|unknown, reason, detail}. «broken» —
// СВЕЖИЙ интерпретатор не импортирует flask/waitress/bcrypt (реальный кейс:
// `opkg upgrade` в Entware сменил minor Python, pip-пакеты остались в каталоге
// старой версии). Работающая панель этого не видит: код уже в памяти. Тогда
// «Перезапуск» и откат отвечают 409, а баннер предлагает ремонт — установщик
// текущей версии чинит зависимости и перезапускает панель.
let rtState = null;  // null = статус ещё не приходил: первое show — без тоста
function renderRuntime(st) {
  const rt = st.runtime || {};
  const broken = rt.state === 'broken';
  if (!broken) {
    if (rtState === 'broken') {
      $('rtBanner').hidden = true;
      if (rt.state === 'ok') flash('Зависимости панели в порядке — её снова можно перезапускать', true);
    }
    rtState = rt.state || 'unknown';
    return;
  }
  const reason = rt.reason || 'Зависимости панели повреждены на диске.';
  const detail = rt.detail || '';
  if (rtState !== 'broken') {
    $('rtBanner').hidden = false;
    // при первой отрисовке баннер и так первый на странице — тост не нужен
    if (rtState !== null) flash('Панель не запустится после перезапуска — см. предупреждение вверху страницы', false);
  }
  if ($('rtReason').textContent !== reason) $('rtReason').textContent = reason;
  if ($('rtDetail').textContent !== detail) $('rtDetail').textContent = detail;
  $('rtDetail').hidden = !detail;
  // рецепт для SSH — теми же командами, что чинит установщик: «Исправить»
  // может быть недоступен (нет хода к GitHub), а текст уже перед глазами
  const hint = rt.hint || '';
  if ($('rtHint').textContent !== hint) $('rtHint').textContent = hint;
  $('rtSsh').hidden = !hint;
  rtState = 'broken';
}

async function runtimeRecheck() {
  const btn = $('btnRtRecheck');
  btn.disabled = true;
  try {
    const d = await jpost('/api/runtime/check', null);
    if (lastStatus) { lastStatus.runtime = d.runtime; renderRuntime(lastStatus); }
    if (d.runtime && d.runtime.state === 'broken') {
      flash('Всё ещё сломано: ' + (d.runtime.detail || 'зависимости не импортируются'), false);
    }
  } catch (e) { flash('Не удалось перепроверить: ' + e.message, false); }
  finally { btn.disabled = false; }
}

// Ремонт = переустановка ТЕКУЩЕЙ версии установщиком (--from-update): его
// deps_check чинит зависимости свежим интерпретатором и только потом
// перезапускает панель; не вышло — умирает до подмены файлов, и эта панель
// продолжает работать. Поэтому успех — не смена версии (её нет), а ДРУГОЙ
// процесс панели (panel.started в /api/status).
async function runtimeRepair() {
  const ok = await askConfirm(
    'Восстановить зависимости и перезапустить панель?\nУстановщик заново поставит текущую версию: '
    + 'проверит Python и модули свежим интерпретатором, доустановит недостающее и перезапустит панель. '
    + 'Прокси (naive) продолжит работать.',
    {ok: 'Исправить'});
  if (!ok) return;
  const before = lastStatus && lastStatus.panel ? lastStatus.panel.started : null;
  let d;
  try { d = await jpost('/api/update/repair', null); }
  catch (e) { flash('Ремонт не запущен: ' + e.message, false); return; }
  const want = String(d.target || '').replace(/^v/, '');
  resetUpdateDialog(true);
  $('updTitle').textContent = 'Восстановление зависимостей';
  $('updMsg').textContent = 'Переустановка v' + want + ': установщик чинит зависимости и перезапускает панель…';
  $('updDlg').showModal();
  flash('Ремонт запущен', true);
  const deadline = Date.now() + 180000;
  let wentDown = false;
  for (;;) {
    await new Promise(res => setTimeout(res, 1000));
    let lg = null;
    try { lg = await jget('/api/update/log?lines=30'); renderUpdLog(lg); } catch (e) { /* рестарт панели */ }
    if (lg && lg.state && lg.state.phase === 'failed'
        && d.pid != null && d.attempt_started != null
        && lg.state.pid === d.pid && lg.state.started === d.attempt_started) {
      $('updStatus').classList.add('failed');
      $('updMsg').textContent = 'Восстановить зависимости не удалось';
      const reason = lg.state.error || 'Установщик завершился с ошибкой — см. лог ниже';
      const code = Number.isInteger(lg.state.exit_code) ? 'Код выхода: ' + lg.state.exit_code + ' · ' : '';
      $('updError').textContent = code + reason + '. Панель продолжает работать прежним кодом, '
        + 'рецепт — в логе установщика. Подробности: '
        + String(d.log || '/opt/var/log/naivepanel-update.log');
      $('updError').hidden = false;
      $('updLogDetails').open = true;
      flash('Не удалось восстановить зависимости — см. лог установщика', false);
      return;
    }
    let st = null;
    try { st = await (await fetch('/api/status', {cache:'no-store'})).json(); }
    catch (e) { wentDown = true; }
    const restarted = st && st.panel && (before != null
      ? st.panel.started !== before           // другой процесс — надёжно и без наблюдённого «упал»
      : wentDown && st.panel.started);        // страховка: панель успела упасть и подняться между поллами
    if (restarted) {
      $('updMsg').textContent = 'Зависимости восстановлены — перезагружаю страницу…';
      setTimeout(() => location.reload(), 900);
      return;
    }
    if (Date.now() > deadline) {
      $('updMsg').textContent = 'Панель не перезапустилась за 3 мин — лог ниже; подробности в '
        + String(d.log || '/opt/var/log/naivepanel-update.log');
      flash('Ремонт не завершился вовремя — см. лог установщика', false);
      return;
    }
  }
}

let tgConfigured = false;

// «Сохранить» не primary, пока отправлять нечего: chat_id и либо новый токен,
// либо уже настроенный канал. Клик по пустой форме давал лишь «укажите chat_id».
function syncTgSave() {
  $('btnTgSave').disabled = !($('tgChat').value.trim()
    && ($('tgToken').value.trim() || tgConfigured));
}

// чип канала в заголовке «Уведомлений»: из поллинга статуса и сразу после
// save/off (ответ /api/notify) — иначе до 3с отстаёт от строки конфига ниже.
// Класс = имя канала: telegram — акцентная пилюля, webhook — нейтральная
function renderNotifyChip(channel) {
  const chip = $('ntState');
  chip.textContent = channel === 'telegram' ? 'Telegram' : (channel === 'webhook' ? 'Webhook' : 'выкл');
  chip.className = 'ntstate' + ((channel === 'telegram' || channel === 'webhook') ? ' ' + channel : '');
}

async function loadNotify() {
  try {
    const d = await jget('/api/notify');
    tgConfigured = !!(d.telegram && d.telegram.configured);
    renderNotifyChip(d.channel);
    $('tgInfo').textContent = tgConfigured
      ? 'бот ' + (d.telegram.bot || 'настроен')
        + (d.telegram.chat_id ? ', chat ' + d.telegram.chat_id : '')
      : 'Telegram не настроен'
        + (d.channel === 'webhook' ? ' (активен webhook из panel.conf)' : '');
    $('tgToken').placeholder = tgConfigured
      ? 'оставьте пустым, чтобы не менять' : '123456:ABC-DEF…';
    if (document.activeElement !== $('tgChat')) {
      $('tgChat').value = (d.telegram && d.telegram.chat_id) || '';
    }
    $('btnTgTest').hidden = !tgConfigured;
    $('btnTgOff').hidden = !tgConfigured;
    syncTgSave();
  } catch (e) { /* transient */ }
}

async function saveTelegram(e) {
  e.preventDefault();
  const token = $('tgToken').value.trim();
  const chat = $('tgChat').value.trim();
  if (!chat) { $('tgMsg').textContent = 'укажите chat_id'; return; }
  if (!token && !tgConfigured) { $('tgMsg').textContent = 'вставьте токен бота'; return; }
  const btn = $('btnTgSave');
  btn.disabled = true;
  $('tgMsg').textContent = 'сохраняю…';
  try {
    const d = await jpost('/api/notify/telegram', {token, chat_id: chat});
    $('tgToken').value = '';
    $('tgMsg').textContent = d.warning || 'Сохранено';
    await loadNotify();
  } catch (err) {
    $('tgMsg').textContent = err.message;
  } finally {
    syncTgSave();
  }
}

async function testTelegram() {
  const btn = $('btnTgTest');
  btn.disabled = true;
  $('tgMsg').textContent = 'отправляю тест…';
  try {
    await jpost('/api/notify/test');
    $('tgMsg').textContent = 'Тест отправлен';
  } catch (err) {
    $('tgMsg').textContent = 'Ошибка: ' + err.message;
  } finally {
    setTimeout(() => { btn.disabled = false; }, 5000);
  }
}

async function offTelegram() {
  if (!await askConfirm('Отключить Telegram-уведомления?',
                        {ok: 'Отключить', danger: true})) return;
  try {
    const d = await jdel('/api/notify/telegram');
    $('tgMsg').textContent = d.warning || 'Отключено';
    await loadNotify();
  } catch (err) { $('tgMsg').textContent = err.message; }
}
$('tgForm').addEventListener('submit', saveTelegram);
$('tgForm').addEventListener('input', syncTgSave);

// --- Системные настройки: безопасные ручки panel.conf по схеме сервера ---------
let sysSettingsData = null;

function renderSysSettingsFields(items) {
  const out = [];
  let group = null;
  for (const it of (items || [])) {
    if (it.group && it.group !== group) {
      group = it.group;
      out.push('<div class="sys-settings-group">' + escapeHtml(group) + '</div>');
    }
    const key = escapeHtml(it.key);
    const label = escapeHtml(it.label || it.key);
    const hint = it.editable === false
      ? 'задано окружением — panel.conf перекрыт; измените окружение'
      : (it.hint || '');
    if (it.kind === 'bool') {
      out.push('<label class="chk"><input type="checkbox" data-sys-key="' + key + '"'
        + (it.value ? ' checked' : '')
        + (it.editable === false ? ' disabled' : '') + '>'
        + label + '</label>');
    } else {
      const type = it.kind === 'int' ? 'number' : 'text';
      let attrs = '';
      if (it.kind === 'int') {
        if (it.min != null) attrs += ' min="' + Number(it.min) + '"';
        if (it.max != null) attrs += ' max="' + Number(it.max) + '"';
      }
      out.push('<label for="sysSet_' + key + '">' + label
        + '<input id="sysSet_' + key + '" data-sys-key="' + key + '" type="' + type + '"'
        + ' value="' + escapeHtml(String(it.value)) + '"' + attrs
        + (it.kind === 'url' ? ' autocomplete="off" spellcheck="false"' : '')
        + (it.editable === false ? ' disabled' : '') + '></label>');
    }
    if (hint) {
      out.push('<p class="hint" style="margin:4px 0 0">' + escapeHtml(hint) + '</p>');
    }
  }
  return out.join('');
}

function sysSettingsChanges() {
  const out = {};
  const items = (sysSettingsData && sysSettingsData.items) || [];
  const root = $('sysSettingsFields');
  const els = root ? root.querySelectorAll('[data-sys-key]') : [];
  const byKey = Object.create(null);
  for (const el of els) byKey[el.dataset.sysKey] = el;
  for (const it of items) {
    if (it.editable === false) continue;
    const el = byKey[it.key];
    if (!el) continue;
    let v;
    if (it.kind === 'bool') v = !!el.checked;
    else if (it.kind === 'int') {
      const raw = String(el.value).trim();
      if (!raw || !Number.isInteger(Number(raw))) {
        throw new Error((it.label || it.key) + ': нужно целое число');
      }
      v = Number(raw);
    } else {
      v = String(el.value).trim();
    }
    if (v !== it.value) out[it.key] = v;
  }
  return out;
}

function syncSysSettingsSave() {
  const btn = $('btnSysSettingsSave');
  if (!btn) return;
  if (!sysSettingsData) { btn.disabled = true; return; }
  try {
    btn.disabled = Object.keys(sysSettingsChanges()).length === 0;
  } catch (e) {
    btn.disabled = false;
  }
}

function renderSysSettings(d) {
  sysSettingsData = d;
  $('sysSettingsFields').innerHTML = renderSysSettingsFields(d.items || []);
  $('btnSysSettingsRestart').hidden = !d.restart_pending;
  $('sysSettingsMsg').textContent = d.restart_pending
    ? 'Есть сохранённые изменения — перезапустите панель, чтобы применить.'
    : '';
  syncSysSettingsSave();
}

async function loadSysSettings() {
  try {
    renderSysSettings(await jget('/api/system-settings'));
  } catch (err) {
    $('sysSettingsMsg').textContent =
      'Не удалось загрузить системные настройки: ' + humanError(err);
  }
}

async function saveSysSettings(e) {
  e.preventDefault();
  if (!sysSettingsData) return;
  let values;
  try { values = sysSettingsChanges(); }
  catch (err) { $('sysSettingsMsg').textContent = err.message; return; }
  if (!Object.keys(values).length) return;
  const btn = $('btnSysSettingsSave');
  btn.disabled = true;
  $('sysSettingsMsg').textContent = 'сохраняю…';
  try {
    const d = await jput('/api/system-settings', {values: values});
    renderSysSettings(d);
    $('sysSettingsMsg').textContent = d.restart_pending
      ? 'Сохранено. Изменения применятся после перезапуска панели.'
      : 'Сохранено.';
  } catch (err) {
    $('sysSettingsMsg').textContent = err.message;
  } finally {
    syncSysSettingsSave();
  }
}

$('sysSettingsForm').addEventListener('submit', saveSysSettings);
$('sysSettingsForm').addEventListener('input', syncSysSettingsSave);
$('sysSettingsForm').addEventListener('change', syncSysSettingsSave);

// Лёгкий поллинг: лог и статус сами показывают, что naive упал, без кликов.
// Пресеты не трогаем — перерисовка списка каждые 3с мешает наведению/клику.
async function pollStatus() {
  try {
    const st = await jget('/api/status');
    lastStatus = st;
    const recovered = noteOk();
    renderStatus(st);
    // Только восстановление после initial-сбоя: кэш строк не трогаем, чтобы
    // не сбрасывать фокус/наведение на каждом обычном recovery.
    if (recovered && !lastPresets.length) await refreshPresets();
  } catch (e) {
    if (isConnError(e)) noteFail(false); // 401/500 — не «нет сети»
  }
}

let lastPresets = []; // кэш для перерисовки при смене selected/поиска без запроса
let presetPings = emptyCheckMap(), presetE2e = emptyCheckMap();
let pingBusy = false, e2eProbeBusy = null, checksEpoch = 0;
function chainAvailable() { return lastPresets.length >= 2; }

// --- Скрытые данные пресетов --------------------------------------------------
// Имя пользователя и адрес upstream — чувствительные данные: по умолчанию они
// спрятаны точками — в строках «Пресетов», у активного пресета на «Обзоре», в
// меню ⋯ и во всех всплывашках (иначе маска бесполезна). Один «глаз» (кнопки
// в шапке «Пресетов» и рядом с адресом на «Обзоре» — на одно состояние)
// показывает их и прячет обратно. Состояние живёт до перезагрузки страницы и
// не запоминается: каждая сессия начинается со скрытого. Редактор не
// маскируется — править нужно видя значения. Это защита от чужого взгляда и
// скриншота, не граница безопасности: /api/configs отдаёт значения как прежде,
// и поиск матчит по ним же.
let presetDataShown = false;
const MASK_USER = '••••', MASK_HOST = '••••••••••••';   // длина фиксированная — не выдаёт настоящую
const PRESET_DATA_TIP = 'имя пользователя и адрес скрыты';

// адрес без порта → точки; порт остаётся различать строки ([::1]:443 тоже)
function maskHost(hostPort) {
  const s = String(hostPort || '');
  const cut = s.lastIndexOf(':');
  const tail = cut > s.lastIndexOf(']') ? s.slice(cut) : '';
  return MASK_HOST + (/^:\d+$/.test(tail) ? tail : '');
}

// Скрытый текст не должен читаться скринридером как «буллет буллет…»:
// точки уходят в aria-hidden, доступное имя говорит, что данные скрыты.
function presetDataHtml(text) {
  return presetDataShown ? escapeHtml(text)
    : '<span aria-hidden="true">' + escapeHtml(text) + '</span><span class="sr-only">' + PRESET_DATA_TIP + '</span>';
}

// Оба «глаза» показывают одно состояние: иконка, подпись и акцент нажатого
// (aria-pressed) — у кнопки в шапке «Пресетов» и у адреса на «Обзоре».
function renderPresetDataButtons() {
  const tip = (presetDataShown ? 'Скрыть' : 'Показать') + ' имена пользователей и адреса пресетов';
  for (const id of ['btnPresetData', 'btnPresetDataOv']) {
    const b = $(id);
    b.innerHTML = presetDataShown ? IC.eyeOff : IC.eye;
    b.setAttribute('aria-pressed', String(presetDataShown));
    b.setAttribute('aria-label', tip);
    b.title = tip;
  }
}

function togglePresetData() {
  presetDataShown = !presetDataShown;
  renderPresetDataButtons();
  renderActivePreset(lastStatus);
  // фокус — на «глазе» вне списка: перерисовка строк его не трогает; список,
  // который ещё не приехал (skel), не заменяем пустым состоянием
  if (lastPresets.length) renderPresets(lastPresets);
}

// host:port без схемы и кредов: в строке пресета он должен читаться, а не
// прятаться за https:// и маской пароля (сам URI остаётся в title).
function proxyHost(proxy) {
  const s = String(proxy || '');
  const at = s.lastIndexOf('@');
  const tail = at >= 0 ? s.slice(at + 1) : s.replace(/^[a-z]+:\/\//i, '');
  return tail.replace(/\/+$/, '') || s;
}

function renderActivePreset(st) {
  const name = st && st.current;
  const p = name && lastPresets.find(item => item.name === name);
  const link = $('activePreset');
  link.textContent = name || '—';
  // без href ссылка выпадает из таб-порядка и не выглядит кликабельной
  if (name) link.setAttribute('href', '#preset=' + encodeURIComponent(name));
  else link.removeAttribute('href');
  // адрес — открытым или точками, как строки «Пресетов» (тот же «глаз»)
  const h = p ? proxyHost(p.proxy) : '';
  $('activeHost').innerHTML = !h ? ''
    : presetDataShown ? escapeHtml(h)
    : '<span aria-hidden="true">' + escapeHtml(maskHost(h)) + '</span><span class="sr-only">адрес скрыт</span>';
  // Активный вне ВКЛЮЧЁННОЙ цепочки: автофейловер его не защищает — на Обзоре
  // предупреждение со ссылкой в «Пресеты». Выключенный или пустой фейловер —
  // не ошибка, на свежей установке не шумим.
  const f = (st && st.failover) || {};
  const chain = Array.isArray(f.chain) ? f.chain : [];
  $('foWarn').hidden = !(name && f.enabled && chain.length > 0 && !chain.includes(name));
}

// строка пресета: протокол · имя пользователя · адрес — или точки вместо
// имени и адреса, пока «глаз» их не показал
function presetMeta(p) {
  const m = String(p.proxy || '').match(/^([a-z]+):\/\//i);
  const scheme = m ? m[1].toLowerCase() : '';
  const host = proxyHost(p.proxy);
  const proto = scheme && scheme !== 'https' ? scheme + ' · ' : '';
  const user = p.username ? (presetDataShown ? p.username : MASK_USER) + ' · ' : '';
  return proto + user + (presetDataShown ? host : maskHost(host));
}

function isActivePreset(p) {
  return activeName ? p.name === activeName : !!p.active;
}

function groupPresets(presets, chain, query) {
  const q = (query || '').trim().toLowerCase();
  const matches = p => !q || (p.name + ' ' + (p.proxy || '')).toLowerCase().includes(q);
  const byName = new Map(presets.map(p => [p.name, p]));
  const members = new Set(chain);
  return {
    chain: chain.map(name => byName.get(name)).filter(p => p && matches(p)),
    outside: presets.filter(p => !members.has(p.name) && matches(p))
      .sort((a, b) => a.name.localeCompare(b.name)),
  };
}

function canReorderChain() {
  return !foBusy && foChainArr.length > 1 && !($('search').value || '').trim();
}

function chainDndEnabled() {
  return chainPointer.matches && canReorderChain();
}

function announce(message) {
  $('msg').textContent = message;
}

function captureFocus() {
  const el = document.activeElement;
  if (!el) return null;
  // чекбоксы (и прочие элементы с id) переживают перерисовку списка: их
  // disabled на время PUT снимает фокус, поэтому запоминаем именно id
  if (el.id) return {id: el.id};
  return el.dataset && el.dataset.action
    ? {action: el.dataset.action, arg: el.dataset.arg || ''} : null;
}

function restoreFocus(f) {
  if (!f) return;
  const byAction = (action) => [...document.querySelectorAll('[data-action]')]
    .find(e => e.dataset.action === action && (e.dataset.arg || '') === f.arg);
  let el = f.id ? document.getElementById(f.id) : byAction(f.action);
  if (!el && f.action === 'foToggle') el = byAction('presetMenu');
  if (!el) return;
  // id-captured кнопка могла выключиться после PUT (например «Вся цепочка»
  // при заполнении): фокус не должен падать на <body>.
  if (el.disabled && f.id) el = $('search');
  // На краях цепочки — противоположная стрелка той же строки, затем её меню.
  if (el.disabled && (f.action === 'foUp' || f.action === 'foDown')) {
    const other = byAction(f.action === 'foUp' ? 'foDown' : 'foUp');
    const menu = byAction('presetMenu');
    el = (other && !other.disabled) ? other : (menu || el);
  }
  // На телефоне стрелка скрыта (порядок — из меню ⋯): focus() по ней no-op — фокус на ⋯ той же строки
  if ((f.action === 'foUp' || f.action === 'foDown') && el.offsetParent === null) el = byAction('presetMenu');
  if (el && !el.disabled && !el.hidden) el.focus();
}

function emptyCheckMap() { return Object.create(null); }

function clearPresetChecks(name) {
  checksEpoch++;
  delete presetPings[name];
  delete presetE2e[name];
}

function fmtCheckTime(ts) {
  const d = new Date(ts * 1000);
  return String(d.getHours()).padStart(2, '0') + ':' + String(d.getMinutes()).padStart(2, '0');
}

function checkBadge(full, short, title, cls) {
  return '<span class="badge check ' + cls + '" title="' + escapeHtml(title) + '">'
    + '<span class="badge-full" aria-hidden="true">' + escapeHtml(full) + '</span>'
    + '<span class="badge-short" aria-hidden="true">' + escapeHtml(short) + '</span>'
    + '<span class="sr-only">' + escapeHtml(full) + '</span></span>';
}

function presetCheckBadges(name) {
  const out = [];
  const p = presetPings[name];
  if (p) {
    // адрес upstream во всплывашке бейджа скрыт вместе с данными пресетов
    const target = p.host ? (presetDataShown ? p.host + ':' + p.port : maskHost(p.host + ':' + p.port))
      : 'upstream';
    const when = fmtCheckTime(p.at);
    if (p.ok) {
      out.push(checkBadge(p.ms + ' мс', p.ms + ' мс',
        'TCP ' + target + ' · ' + p.ms + ' мс · проверено ' + when, 'ok'));
    } else {
      out.push(checkBadge('недоступен', 'нет',
        'TCP ' + target + ' · недоступен: ' + (p.error || '?') + ' · проверено ' + when, 'fail'));
    }
  }
  if (e2eProbeBusy === name) {
    out.push(checkBadge('E2E…', 'E2E…',
      'Идёт E2E-проверка через временный naive', 'busy'));
  } else if (presetE2e[name]) {
    const r = presetE2e[name];
    if (r.ok) {
      out.push(checkBadge('E2E ' + r.ms + ' мс', 'E2E',
        'E2E ok · ' + r.ms + ' мс'
        + (r.exit_ip ? ' · exit ' + r.exit_ip : '')
        + (r.note ? ' · ' + r.note : '')
        + ' · проверено ' + fmtCheckTime(r.at), 'ok'));
    } else {
      out.push(checkBadge('E2E сбой', 'E2E ✗',
        'E2E сбой: ' + (r.error || '?') + ' · проверено ' + fmtCheckTime(r.at), 'fail'));
    }
  }
  return out.join('');
}

async function pingAllPresets() {
  if (pingBusy) return;
  const b = $('btnPingAll');
  const label = b.textContent;
  const epoch = checksEpoch;
  pingBusy = true;
  b.disabled = true;
  b.textContent = 'Проверяю…';
  try {
    const d = await jpost('/api/presets/ping', {});
    if (epoch !== checksEpoch) return;
    const at = d.checked_at || Math.floor(Date.now() / 1000);
    const next = emptyCheckMap();
    for (const r of (d.results || [])) {
      next[r.name] = {host: r.host, port: r.port, ok: !!r.ok,
                      ms: r.ms, error: r.error || null, at};
    }
    presetPings = next;
    const total = (d.results || []).length;
    const alive = (d.results || []).filter(r => r.ok).length;
    flash('Пинг проверен: доступно ' + alive + ' из ' + total, alive > 0);
  } catch (e) {
    flash(e.message, false);
  } finally {
    pingBusy = false;
    b.disabled = false;
    b.textContent = label;
    renderPresets(lastPresets);
  }
}

async function presetE2E(name) {
  if (e2eProbeBusy) {
    flash('E2E-проверка уже идёт: ' + e2eProbeBusy, false);
    return;
  }
  const epoch = checksEpoch;
  e2eProbeBusy = name;
  delete presetE2e[name];
  renderPresets(lastPresets);
  try {
    const d = await jpost('/api/presets/' + encodeURIComponent(name) + '/e2e', {});
    if (epoch !== checksEpoch || !lastPresets.some(p => p.name === name)) return;
    presetE2e[name] = {ok: !!d.ok, ms: d.ms, exit_ip: d.exit_ip || null,
                       error: d.error || null, note: d.note || null,
                       at: Math.floor(Date.now() / 1000)};
  } catch (e) {
    flash(e.message, false);
  } finally {
    if (e2eProbeBusy === name) e2eProbeBusy = null;
    renderPresets(lastPresets);
  }
}

function renderPresetRow(p) {
  const chainOn = chainAvailable();
  const idx = chainOn ? foChainArr.indexOf(p.name) : -1;
  const inChain = idx >= 0;
  const isActive = isActivePreset(p);
  const full = chainOn && !inChain && foChainArr.length >= FO_CHAIN_MAX;
  const name = escapeHtml(p.name);
  // Маска пароля — только для title показанной строки. Пока данные скрыты
  // «глазом», title не показывает и их: только пояснение.
  const masked = String(p.proxy || '').replace(/:\/\/[^@]+@/, '://***@');
  const tip = presetDataShown ? masked : 'Имя пользователя и адрес скрыты — показывает «глаз» в шапке';
  const badge = (full, short, title, cls) => '<span class="badge' + (cls ? ' ' + cls : '') + '" title="' + (title || full) + '">'
    + '<span class="badge-full" aria-hidden="true">' + full + '</span>'
    + '<span class="badge-short" aria-hidden="true">' + short + '</span>'
    + '<span class="sr-only">' + full + '</span></span>';
  const role = !chainOn ? ''
    : (idx === 0
      ? badge('основной', 'осн.', 'Основной в цепочке')
      : (idx > 0 ? badge('резерв ' + (idx + 1), '№' + (idx + 1), 'Резерв ' + (idx + 1)) : ''));
  const activeBadge = badge('активен сейчас', 'активен', 'Активен сейчас', 'status');
  const reorder = chainOn && inChain
    ? '<span class="reorder" role="group" aria-label="Порядок ' + name + '">'
      + '<button type="button" class="ghost iconbtn reorder-btn" data-action="foUp" data-arg="' + name + '"'
      + ' aria-label="Выше: ' + name + '" title="Выше"'
      + (idx === 0 || !canReorderChain() ? ' disabled' : '') + '>' + IC.up + '</button>'
      + '<button type="button" class="ghost iconbtn reorder-btn" data-action="foDown" data-arg="' + name + '"'
      + ' aria-label="Ниже: ' + name + '" title="Ниже"'
      + (idx === foChainArr.length - 1 || !canReorderChain() ? ' disabled' : '') + '>' + IC.down + '</button></span>'
    : '';
  const add = chainOn && !inChain
    ? '<button type="button" class="ghost chain-add" data-action="foToggle" data-arg="' + name + '"'
      + (full || foBusy ? ' disabled' : '')
      + ' title="' + (full ? 'Цепочка заполнена: ' + FO_CHAIN_MAX + '/' + FO_CHAIN_MAX : 'Добавить в конец цепочки')
      + '">В цепочку</button>'
    : '';
  return '<li class="preset-row ' + (inChain ? 'in-chain' : 'outside')
    + (isActive ? ' active' : '') + (p.name === current ? ' selected' : '')
    + '" data-preset-name="' + name + '"' + (inChain ? ' data-chain-index="' + idx + '"' : '')
    + (inChain ? ' draggable="' + (chainDndEnabled() ? 'true' : 'false') + '"' : '') + '>'
    + reorder
    + '<button class="sel" data-action="select" data-arg="' + name + '"'
    + (p.name === current ? ' aria-current="true"' : '') + '>'
    + '<span class="ptop"><span class="name" title="' + name + '">' + name + '</span>'
    + (isActive ? activeBadge : '') + '</span>'
    + '<span class="pmeta"><span class="proxy" title="' + escapeHtml(tip) + '">'
    + presetDataHtml(presetMeta(p)) + '</span>'
    + '<span class="pbadges">' + role + presetCheckBadges(p.name) + '</span></span></button>'
    + add
    + '<button class="kebab" type="button" data-action="presetMenu" data-arg="' + name + '"'
    + ' aria-label="Действия с ' + name + '" aria-haspopup="dialog">' + IC.more + '</button></li>';
}

function renderPresets(presets) {
  lastPresets = presets;
  renderActivePreset(lastStatus);
  syncEditorChrome();
  renderFoSortPing();
  // Счётчик цепочки зависит и от списка: после восстановления связи
  // refreshPresets не трогает renderFailover, и «N из 0» залипал бы.
  $('foCount').textContent = foChainArr.length + ' из ' + presets.length
    + (foChainArr.length >= FO_CHAIN_MAX ? ' · лимит ' + FO_CHAIN_MAX : '');
  setEditorState(); // activeName приходит из статуса — чип должен поспевать
  const q = ($('search').value || '').trim().toLowerCase();
  const groups = groupPresets(presets, foChainArr, q);
  $('reorderHint').hidden = !q || !chainAvailable();
  const ul = $('presetList');
  ul.setAttribute('aria-busy', 'false');

  if (!presets.length) {
    ul.innerHTML = '<li class="empty" aria-live="polite">' + IC.empty + '<b>Пресетов пока нет</b>'
      + '<span class="hint">Вставьте строку подключения выше или нажмите «+ Новый»</span>'
      + '<button type="button" class="ghost" data-action="focusQuick">Вставить ссылку</button></li>';
    return;
  }
  if (q && !groups.chain.length && !groups.outside.length) {
    ul.innerHTML = '<li class="empty" aria-live="polite">' + IC.search + '<b>Ничего не найдено</b>'
      + '<span class="hint">Попробуйте другое слово или очистите поиск</span></li>';
    return;
  }
  if (!chainAvailable()) {
    const rows = [...groups.chain, ...groups.outside]
      .sort((a, b) => a.name.localeCompare(b.name));
    ul.innerHTML = rows.map(renderPresetRow).join('');
    return;
  }

  const heading = (title, hint) => '<li class="preset-group"><h3>' + title
    + (hint ? '<span>' + hint + '</span>' : '') + '</h3></li>';
  const parts = [];
  const primary = groups.chain.find(p => foChainArr.indexOf(p.name) === 0);
  const reserves = groups.chain.filter(p => foChainArr.indexOf(p.name) > 0);
  if (primary) {
    parts.push(heading('Основной в цепочке'));
    parts.push(renderPresetRow(primary));
  }
  if (reserves.length) {
    parts.push(heading('Резервные', 'переключение сверху вниз'));
    parts.push(...reserves.map(renderPresetRow));
  }
  if (!q && !foChainArr.length) {
    parts.push('<li class="group-empty">Цепочка пуста — добавьте пресет через «В цепочку».</li>');
  }
  if (!q || groups.outside.length) {
    parts.push(heading('Вне цепочки'));
    if (groups.outside.length) parts.push(...groups.outside.map(renderPresetRow));
    else parts.push('<li class="group-empty">Все пресеты уже в цепочке</li>');
  }
  ul.innerHTML = parts.join('');
}

// Меню действий строки: единственное место, где живут активация, цепочка,
// дублирование и удаление. Активному пресету не предлагаем активировать его
// ещё раз или удалить — сервер такие операции всё равно отклонит.
function openPresetMenu(name) {
  const p = lastPresets.find(x => x.name === name);
  if (!p) return;
  const isActive = isActivePreset(p);
  const chainOn = chainAvailable();
  const inChain = chainOn && foChainArr.includes(name);
  const full = chainOn && !inChain && foChainArr.length >= FO_CHAIN_MAX;
  const n = escapeHtml(name);
  const acts = [];
  $('pmTitle').textContent = name;
  $('pmMeta').innerHTML = presetDataHtml(presetMeta(p) + (isActive ? ' · активен сейчас' : ''));
  if (!isActive)
    acts.push('<button type="button" class="ghost" data-action="activate" data-arg="' + n + '">Сделать активным</button>');
  if (chainOn && inChain) {
    // Порядок — и из меню: на телефоне стрелки ↑↓ в строке скрыты (съедали 30 % ширины)
    const idx = foChainArr.indexOf(name);
    const can = canReorderChain();
    acts.push('<button type="button" class="ghost" data-action="foUp" data-arg="' + n + '"'
      + (idx === 0 || !can ? ' disabled' : '') + '>Выше в цепочке</button>');
    acts.push('<button type="button" class="ghost" data-action="foDown" data-arg="' + n + '"'
      + (idx === foChainArr.length - 1 || !can ? ' disabled' : '') + '>Ниже в цепочке</button>');
    acts.push('<button type="button" class="ghost" data-action="foToggle" data-arg="' + n + '"'
      + (foBusy ? ' disabled' : '') + '>Убрать из цепочки</button>');
  }
  acts.push('<button type="button" class="ghost" data-action="presetE2E" data-arg="' + n + '"'
    + (e2eProbeBusy ? ' disabled' : '') + '>Проверить прокси (E2E)</button>');
  acts.push('<button type="button" class="ghost" data-action="duplicate" data-arg="' + n + '">Дублировать</button>');
  if (!isActive)
    acts.push('<button type="button" class="ghost danger" data-action="del" data-arg="' + n + '">Удалить</button>');
  $('pmActions').innerHTML = acts.join('');
  $('presetMenuDlg').showModal();
}

function escapeHtml(s) { return String(s).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }

// Редактор открыт/закрыт: единственный признак — состояние нативного диалога.
function isEditorOpen() { return $('presetDlg').open; }

function openEditorDialog() {
  const dlg = $('presetDlg');
  if (!dlg.open) dlg.showModal();
}

// Мгновенный переход без smooth-анимации. behavior:'instant' поддерживают не
// все движки: неизвестное значение enum бросает TypeError. Без фолбэка это
// исключение попадало бы в catch selectPreset и показывало сырой текст ошибки.
function scrollInstant(el, block) {
  try { el.scrollIntoView({block, behavior:'instant'}); }
  catch (e) { el.scrollIntoView({block}); }
}

// Возврат фокуса на строку пресета (после Esc/✕): без этого фокус падал бы
// на <body>, и клавиатурный пользователь терял место в списке.
function focusPresetRow(name) {
  if (!name) return false;
  const row = [...document.querySelectorAll('ul.presets .sel')]
    .find(b => b.dataset.arg === name);
  if (!row) return false;
  scrollInstant(row, 'center');
  row.focus({preventScroll:true});
  return true;
}

// После удаления выбранного пресета строки с этим именем уже нет: фокус
// возвращаем на первую строку списка, иначе он упал бы на <body>.
function focusFirstPresetRow() {
  const row = document.querySelector('ul.presets .sel');
  if (!row) return false;
  scrollInstant(row, 'center');
  row.focus({preventScroll:true});
  return true;
}

// Оболочка по состоянию пресетов: фейловер нужен только при 2+ пресетах,
// экспорт — при хотя бы одном; пустая установка — без пустого редактора,
// открытый редактор — без пустого состояния, закрытый при наличии пресетов —
// одна строка «Пресет не выбран» вместо пустого заголовка.
function syncEditorChrome() {
  const noPresets = !lastPresets.length;
  $('foSection').hidden = lastPresets.length < 2;
  $('btnExport').hidden = noPresets;
}

async function selectPreset(name, fromRoute = false) {
  if (!fromRoute && !(await navigate('presets', {focus:false}))) return;
  // Этот пресет уже открыт: форму не перезагружаем — GET затёр бы несохранённые
  // правки без запроса. Сюда приходят back/forward к записи с тем же
  // #preset=<name> и повторный клик по строке (тогда просто показываем редактор).
  if (name === current && isEditorOpen()) {
    if (!fromRoute) {
      scrollInstant($('editorTitle'), 'start');
      $('editorTitle').focus({preventScroll:true});
    }
    return;
  }
  if (name !== current && !(await maybeDiscard())) {
    if (fromRoute) history.replaceState(null, '', acceptedHash);
    return;
  }
  const seq = ++selectSeq;
  try {
    const cfg = await jget('/api/configs/'+encodeURIComponent(name));
    if (seq !== selectSeq) return; // выбрали другой пресет, пока шли данные
    // current — только после успешного ответа: упавший GET не должен
    // оставлять current на пресете, чья форма не загружена (от current
    // зависят закрытие, удаление и возврат фокуса).
    current = name;
    $('editorTitleText').textContent = 'Редактор — '+name;
    $('btnCloseEditor').hidden = false;
    openEditorDialog();
    syncEditorChrome();
    $('f_name').value = name;
    $('f_name').disabled = false;
    // upstream/username приходят с сервера уже разобранными (без пароля),
    // так что регэксп-парсинг proxy-URI на клиенте не нужен
    $('f_upstream').value = cfg.upstream || '';
    $('f_username').value = cfg.username || '';
    resetPwField();
    $('f_log').value = cfg.log || '';
    $('f_host_resolver_rules').value = cfg['host-resolver-rules'] || '';
    $('f_extra_headers').value = cfg['extra-headers'] || '';
    $('f_insecure_concurrency').value = cfg['insecure-concurrency'] || '';
    editorOriginalPayload = {...formPayload()};
    dirty = false;
    setHash(name);
    setEditorState();
    // Список ещё не загружен (deep link при старте) — не рисуем пустое состояние
    // «Пресетов пока нет» поверх skeleton: подсветить нечего.
    if (lastPresets.length) renderPresets(lastPresets);
    $('msg').textContent = '';
    // Диалог сам ловит фокус; отдаём его заголовку (tabindex="-1"),
    // а не оставляем на кнопке закрытия.
    $('editorTitle').focus({preventScroll:true});
  } catch (e) { flash(e.message, false); }
}

async function newPreset() {
  if (!(await maybeDiscard())) return false;
  current = null;
  $('editorTitleText').textContent = 'Редактор — новый';
  $('btnCloseEditor').hidden = false;
  openEditorDialog();
  syncEditorChrome();
  $('f_name').disabled = false;
  ['f_name','f_upstream','f_username','f_log','f_host_resolver_rules','f_extra_headers','f_insecure_concurrency']
    .forEach(id => $(id).value = '');
  resetPwField();
  editorOriginalPayload = null;
  dirty = false;
  setHash(null);
  setEditorState();
  renderPresets(lastPresets); // снять подсветку выбора
  $('f_name').focus();
  return true;
}

// Импорт пресета одной строкой (3.2): вставил https://user:pass@host —
// сервер разложил URI по полям (парсер один, см. /api/configs/parse),
// редактор открыт и помечен «изменено». Имя — предложение из хоста;
// занятое получает суффикс -2/-3 (как duplicate).
async function quickImport() {
  const raw = $('quickUri').value.trim();
  if (!raw) { $('quickUri').focus(); return; }
  let d;
  try { d = await jpost('/api/configs/parse', {uri: raw}); }
  catch (e) { flash(e.message, false); return; }
  // сброс правок отклонён — форма не наша: ничего не заполняем
  if (!(await newPreset())) return;
  let name = d.name || 'preset';
  const taken = new Set((lastPresets || []).map(p => p.name));
  for (let n = 2; taken.has(name); n++) name = (d.name || 'preset') + n;
  $('f_name').value = name;
  $('f_upstream').value = d.upstream || '';
  $('f_username').value = d.username || '';
  $('f_password').value = d.password || '';
  dirty = true; // заполненный черновик: maybeDiscard спросит при уходе с редактора
  setEditorState();
  $('quickUri').value = '';
  if (!d.decomposed)
    flash('URI не разложен по полям: схема '+d.scheme+':// осталась в upstream целиком — проверьте форму', false);
  else if (!d.creds)
    flash('Разложено, но кредов в строке не было — заполните username и пароль', false);
  else flash('Разложено в редактор — проверьте имя и сохраните', true);
  // Фокус — на имя (с выделением: ввод тут же заменит предложенное): listen
  // можно оставить пустым, адрес по умолчанию подставит сервер.
  $('f_name').focus();
  $('f_name').select();
}

// Единственная точка фактического закрытия редактора: closeEditor/del
// переиспользуют. Фокус не трогаем — его возвращает вызывающий: closeEditor
// после перерисовки списка, del — на первую строку после refreshAll.
function hideEditor() {
  current = null;
  editorOriginalPayload = null;
  dirty = false;
  const dlg = $('presetDlg');
  if (dlg.open) dlg.close();
  setHash(null);
  setEditorState();
  syncEditorChrome();
}

// Esc в диалоге: нативный cancel сам форму не закрывает — сначала dirty-guard.
let editorClosing = false;
$('presetDlg').addEventListener('cancel', async (e) => {
  e.preventDefault();
  if (editorClosing) return;
  editorClosing = true;
  try { await closeEditor(); }
  finally { editorClosing = false; }
});

// Чип состояния редактора (UX-04): ровно три состояния — «активен»
// (открытый пресет сейчас работает), «изменено» (несохранённые правки),
// «сохранено». Пустой = черновик нового пресета без правок.
function setEditorState() {
  const el = $('editorState');
  if (!current) {
    el.textContent = '';
    el.className = 'edstate';
  } else if (dirty) {
    el.textContent = 'изменено';
    el.className = 'edstate dirty';
  } else if (activeName && current === activeName) {
    el.textContent = 'активен';
    el.className = 'edstate active';
  } else {
    el.textContent = 'сохранено';
    el.className = 'edstate';
  }
  renderEditorChrome();
}

// Чистое переименование и пустой password не меняют эффективный config naive.
function hasEffectiveConfigChanges() {
  if (!editorOriginalPayload) return true;
  const now = formPayload();
  return Object.keys(now).some(key => {
    if (key === 'name') return false;
    if (key === 'password') return now.password !== '';
    return JSON.stringify(now[key]) !== JSON.stringify(editorOriginalPayload[key]);
  });
}

// Кнопки редактора по состоянию: активный пресет нельзя ни активировать
// повторно, ни удалить (сервер такие операции всё равно отклонит), а
// «Сохранить» без правок не дёргает restart активного пресета.
function renderEditorChrome() {
  const has = !!current;
  const row = lastPresets.find(p => p.name === current);
  // Свежий activeName важнее поля active в кэше списка: после автофейловера
  // пресеты приходят с сервера со старым active, и OR с ним заблокировал бы
  // ручной возврат на основной.
  const isActive = has && (current === activeName || !!(row && isActivePreset(row)));
  // Перед переключением запоминаем фокус: скрытая/выключенная кнопка уронила
  // бы его на <body> — уводим на заголовок редактора (tabindex="-1").
  const focused = document.activeElement;
  const chromeFocused = !!(focused
    && focused.matches('#btnActivate, #btnDelete, #btnSave'));
  $('btnActivate').hidden = !has || isActive;
  $('btnDelete').hidden = !has || isActive;
  $('btnSave').disabled = saving || (has && !dirty);
  // Единственное место, где выключается Activate: activate() включает флаг
  // ДО вызова chrome, чтобы capture/rescue ниже успели увести фокус.
  $('btnActivate').disabled = activating;
  $('editorApplyHint').hidden = !(isActive && dirty && hasEffectiveConfigChanges());
  if (chromeFocused && isEditorOpen() && (focused.hidden || focused.disabled))
    $('editorTitle').focus({preventScroll:true});
}

async function closeEditor() {
  if (!(await maybeDiscard())) return;
  const name = current;
  hideEditor();
  renderPresets(lastPresets);
  if (!focusPresetRow(name)) $('search').focus();
}

// --- Дублирование с именем копии ---------------------------------------------
// Дублирование создаёт независимую копию, включая пароль; переименование
// исходного пресета выполняется обычным Save в редакторе.
let dupSrc = null;  // какой пресет дублируем
let dupDone = false; // закрыт после успешного запроса (фокус решает редактор)

// Правила имени — зеркала серверных NAME_RE и RESERVED_NAMES: подсказка по
// ходу ввода, окончательно решает сервер (400/409 придут в ту же строку).
const NAME_RE = /^[a-zA-Z0-9_\-.]{1,64}$/;
const nameTaken = (name, exceptName = null) => lastPresets.some(
  p => p.name === name && p.name !== exceptName);
function nameProblem(name, exceptName = null) {
  if (!name) return 'введите имя';
  if (!NAME_RE.test(name)) return 'латиница, цифры, _ - .; до 64 символов';
  if (name === 'export' || name === 'import') return 'имя занято служебным адресом панели';
  if (nameTaken(name, exceptName)) return 'пресет с таким именем уже есть';
  return '';
}

// Предложение имени копии — схема сервера без поля name: name-copy, при
// занятости name-copy2… (база урезана, чтобы суффикс влез в 64 символа).
function suggestCopyName(name) {
  const base = (name + '-copy').slice(0, 58);
  let candidate = base;
  for (let n = 2; nameTaken(candidate); n++) candidate = base + n;
  return candidate;
}

// «⋯» строки пресета — триггер диалога дублирования; фокус после закрытия
// возвращается сюда по имени (кнопка могла перерисоваться, пока диалог открыт).
function focusPresetMenuTrigger(name) {
  const kebab = [...document.querySelectorAll('ul.presets .kebab')]
    .find(b => b.dataset.arg === name);
  if (!kebab) return false;
  kebab.focus({preventScroll:true});
  return true;
}

function setDupHint(msg) {
  $('dupHint').textContent = msg;
  $('dupHint').classList.toggle('bad', !!msg);
}

function dupPreset(name) {
  const p = lastPresets.find(x => x.name === name);
  if (!p || $('dupDlg').open) return;
  dupSrc = name;
  dupDone = false;
  let sub = 'Копия «' + name + '» перенесёт пароль.';
  if (isActivePreset(p)) sub += ' Оригинал активен: удалить его можно будет после переключения на копию.';
  if (foChainArr.includes(name)) sub += ' В цепочку фейловера копия не входит — добавьте её заново.';
  $('dupSub').textContent = sub;
  $('dupName').value = suggestCopyName(name);
  setDupHint('');
  $('btnDup').disabled = false;
  $('dupDlg').showModal();
  $('dupName').focus();
  $('dupName').select(); // предложенное имя заменяется вводом
}

async function submitDuplicate(e) {
  e.preventDefault();
  if (!dupSrc) return;
  const wanted = $('dupName').value.trim();
  const problem = nameProblem(wanted);
  if (problem) { setDupHint(problem); $('dupName').focus(); return; }
  const btn = $('btnDup');
  btn.disabled = true;
  setDupHint('создаю…');
  try {
    const d = await jpost('/api/configs/'+encodeURIComponent(dupSrc)+'/duplicate', {name: wanted});
    dupDone = true;
    $('dupDlg').close();
    flash('Скопирован: '+d.name+' (пароль перенесён)', true);
    await refreshAll();
    await selectPreset(d.name);
    // Редактор не открылся (подтверждение на грязном черновике отменено):
    // список перерисован, фокус остался на удалённой кнопке «⋯» или на <body>.
    if (current !== d.name) focusPresetMenuTrigger(dupSrc);
  } catch (err) {
    setDupHint(err.message);
    btn.disabled = false;
    $('dupName').focus();
    $('dupName').select();
  }
}
$('dupForm').addEventListener('submit', submitDuplicate);
$('dupName').addEventListener('input', () => {
  const v = $('dupName').value.trim();
  setDupHint(v ? nameProblem(v) : '');
});
// Отмена (Esc, «Отмена»): браузер возвращает фокус на элемент, бывший в фокусе
// до showModal, — обычно это «⋯» (закрытое меню возвращает фокус синхронно).
// Но строка могла перерисоваться, пока диалог был открыт: записанная кнопка
// уже detached, и фокус ушёл бы на <body>. Возвращаем на «⋯» по имени.
$('dupDlg').addEventListener('close', () => {
  if (!dupDone) focusPresetMenuTrigger(dupSrc);
});

function setPwShown(show) {
  $('f_password').type = show ? 'text' : 'password';
  $('btnPw').textContent = show ? 'скрыть' : 'показать';
}

// Начало сессии редактора (selectPreset/newPreset): поле как в пустой форме.
function resetPwField() {
  pwReq++;                // поздний ответ reveal не должен писать в новую форму
  revealedPw = null;
  $('f_password').value = '';
  setPwShown(false);
  $('btnPw').disabled = false; // запрос прошлой сессии не держит кнопку выключенной
}

// «показать»/«скрыть». GET не отдаёт сохранённый пароль (SEC-02), поэтому для
// пустого поля сохранённого пресета он запрашивается явно — как «Экспорт».
async function togglePw() {
  const i = $('f_password'), b = $('btnPw');
  if (b.disabled) return;  // запрос уже летит: повторный клик не шлёт второй
  if (i.type === 'text') {
    // Показанный и не правленный пароль убираем: пустое поле снова значит
    // «оставить прежний». Правленный — уже ввод пользователя, остаётся.
    if (revealedPw !== null && i.value === revealedPw) i.value = '';
    revealedPw = null;
    setPwShown(false);
    return;
  }
  if (current && !i.value) {
    const req = ++pwReq;
    b.disabled = true;
    try {
      const d = await jpost('/api/configs/'+encodeURIComponent(current)+'/reveal');
      // Сессия сменилась, редактор закрыт или пользователь сам успел ввести
      // пароль — ответ не пишем: ввод затёрся бы, а «Сохранить» оставил бы прежний.
      if (req !== pwReq || !isEditorOpen() || i.value) return;
      if (!d.password) { flash('В этом пресете пароль не сохранён', true); return; }
      revealedPw = d.password;
      i.value = d.password;
    } catch (e) { flash(e.message, false); return; }
    finally {
      // Чужой сессии ответ кнопку не трогает: её resetPwField уже включил,
      // а в новой сессии может лететь собственный запрос.
      if (req === pwReq) {
        b.disabled = false;
        // Выключенная кнопка роняет фокус на <body>: возвращаем, если пользователь никуда не ушёл.
        if (document.activeElement === document.body) b.focus({preventScroll:true});
      }
    }
  }
  setPwShown(true);
}

// TCP-пинг upstream с роутера: отличает «прокси лежит» от «сеть недоступна».
async function probeUpstream() {
  const b = $('btnProbe');
  b.disabled = true; b.textContent = '…';
  try {
    const d = await jpost('/api/probe', {upstream: $('f_upstream').value.trim()});
    flash(d.ms != null
      ? 'upstream доступен: '+d.ms+'мс ('+escapeHtml(d.host)+':'+d.port+')'
      : 'upstream НЕ доступен: '+(d.error || '?'), d.ms != null);
  } catch (e) { flash(e.message, false); }
  finally { b.disabled = false; b.textContent = 'пинг'; }
}

// E2E-проверка: реальный запрос ЧЕРЕЗ listen активного пресета (туннель до
// echo-сервера + exit-IP). probe выше — «до upstream есть TCP», это —
// «прокси действительно проксирует»: креды, форвардинг, remote-DNS.
async function checkProxy() {
  const b = $('btnE2e'), info = $('e2eMsg');
  e2eBusy = true;
  b.disabled = true; b.textContent = 'Проверяю…';
  info.textContent = 'запрос через прокси…';
  $('e2eLogLink').hidden = true;
  try {
    const d = await jpost('/api/e2e', {});
    const short = d.ok
      ? 'через прокси' + (d.exit_ip ? ' · exit '+d.exit_ip : '') + ' · '+d.ms+'мс'
        + (d.note ? ' · '+d.note : '')
      : 'НЕ работает — '+(d.error || '?');
    info.textContent = short;
    // сбой — рядом путь к журналу: почему, видно там
    $('e2eLogLink').hidden = !!d.ok;
    flash(d.ok ? 'Прокси работает: '+short : 'Прокси '+short, !!d.ok);
  } catch (e) { info.textContent = e.message; flash(e.message, false); }
  finally {
    e2eBusy = false;
    b.textContent = 'Проверить прокси';
    renderServiceButtons(lastStatus || {}, true);
  }
}

// Спарклайн истории E2E: полоска зелёный/красный по проверкам монитора +
// подпись с доступностью и средней задержкой. Данные меняются раз в
// интервал монитора — обновляем раз в 30с, не в 3-секундном полле.
async function loadSpark() {
  try { drawSpark(await jget('/api/e2e/history?last=120')); }
  catch (e) { /* тихо: спарклайн некритичен */ }
}
function drawSpark(d) {
  const box = $('e2eSpark');
  if (d.monitor === false) { box.hidden = true; return; }
  const es = d.entries || [];
  if (!es.length) { box.hidden = true; return; }
  box.hidden = false;
  const n = es.length, w = 100 / n;
  let bars = '';
  for (let i = 0; i < n; i++) {
    const e = es[i];
    bars += '<rect x="'+(i * w).toFixed(2)+'" y="'+(e.ok ? 4 : 0)
      +'" width="'+Math.max(w - 0.4, 0.3).toFixed(2)+'" height="'+(e.ok ? 12 : 16)
      +'" style="fill:'+(e.ok ? 'var(--status-ok)' : 'var(--err)')+'"/>';
  }
  const st = d.stats || {};
  const win = st.window_s ? fmtSpan(st.window_s) : '';
  const last = es[n - 1];
  // текстовый эквивалент полосок для скринридера (UX-03): не только цвет
  const summary = 'E2E-история: '+n+' проверок'
    + (st.availability != null ? ', успешных '+st.availability+'%' : '')
    + (st.avg_ms != null ? ', в среднем '+st.avg_ms+'мс' : '')
    + ', последняя — '+(last.ok ? 'успешна' : 'сбой');
  box.innerHTML = '<svg viewBox="0 0 100 16" preserveAspectRatio="none" aria-hidden="true">'+bars+'</svg>'
    + '<span class="cap">E2E '+(st.availability != null ? st.availability+'%' : '')
    + (st.avg_ms != null ? ' · в среднем '+st.avg_ms+'мс' : '')
    + (win ? ' · '+win : '')+'</span>'
    + '<span class="sr-only">'+summary+'</span>';
  box.title = 'последние '+n+' проверок монитора: зелёный — прокси работает, красный — сбой (подробности — лог панели)';
}
function fmtSpan(s) {
  const h = Math.floor(s/3600), m = Math.round(s%3600/60);
  if (h) return m ? h+'ч '+m+'м' : h+'ч';
  return m ? m+'м' : '<1м';
}

// Фейловер: состав и порядок редактируются прямо в едином списке пресетов.
// Каждое изменение сразу уходит PUT /api/failover, без черновиков. «Основной»
// — chain[0]; «активен сейчас» — независимое состояние из /api/status.
let foChainArr = [];       // эффективная цепочка с сервера
let foEnabled = false;     // фейловер включён
let foAutoReturn = false;  // авто-возврат
let foBusy = false;        // идёт PUT — контролы заблокированы
let foLast = null;         // последний ответ /api/failover (для перерисовки)
let activeName = null;     // активный пресет (из /api/status)
const chainPointer = matchMedia('(hover:hover) and (pointer:fine)');
let draggedPreset = null;

let FO_CHAIN_MAX = 8; // дефолт; реальный предел приходит с сервера (chain_max)

const foEq = (a, b) => a.length === b.length && a.every((v, i) => v === b[i]);

function applyFailover(d) {
  foLast = d;
  if (d.chain_max) FO_CHAIN_MAX = d.chain_max;
  foChainArr = Array.isArray(d.chain) ? d.chain.slice() : [];
  foEnabled = !!d.enabled;
  foAutoReturn = !!d.auto_return;
  clearChainDrag();
  renderFailover(d);
  renderPresets(lastPresets);
}

async function loadFailover() {
  if (foBusy) return;  // не затирать состояние, пока летит PUT
  try { applyFailover(await jget('/api/failover')); }
  catch (e) { /* transient */ }
}

// Основная строка не повторяет имена всей цепочки; счётчики — в <details>.
function foInfoLine(d) {
  const chain = d.chain || [];
  const detail = [];
  let t;
  if (!d.monitor) t = 'монитор выключен в системных настройках';
  else if (!chain.length) t = 'выкл, цепочка пуста';
  else if (!d.enabled) t = 'выкл · пресетов в цепочке: ' + chain.length;
  else {
    t = 'вкл · пресетов в цепочке: ' + chain.length;
    if (d.idle) t += ' · пауза: ' + d.idle;
    else {
      if (d.active_index != null) t += ' · актив ' + (d.active_index + 1) + '/' + chain.length;
      if (d.last_ok != null) {
        t += ' · последняя проверка: ' + (d.last_ok
          ? 'успешно' : 'сбой (' + d.fails + '/' + d.threshold + ')');
      }
    }
    if (d.probing_fast && d.last_ok === false) detail.push('частые проверки');
    if (d.switches) detail.push('переключений: ' + d.switches);
    if (d.auto_return) {
      if (d.return_watch) {
        detail.push('ждём возврата: ' + d.return_watch.name + ' '
          + d.return_watch.streak + '/' + d.return_watch.need);
      }
      if (d.returns) detail.push('возвратов: ' + d.returns);
    }
  }
  // «вне цепочки» имеет смысл только при настроенной цепочке: пустая цепочка
  // (вся установка без фейловера) — не предупреждение
  if (activeName && chain.length && !chain.includes(activeName)) t += ' · активный вне цепочки';
  if (d.last_error) detail.push('последняя ошибка: ' + d.last_error);
  return {text: 'фейловер: ' + t,
          title: d.last_error ? String(d.last_error) : '',
          detail: detail.join(' · ')};
}

function renderFoInfo(d) {
  const line = foInfoLine(d);
  $('foInfo').textContent = line.text;
  $('foInfo').title = line.title;
  $('foDetail').textContent = line.detail;
  $('foAdvanced').hidden = !line.detail;
}

function renderFailover(d) {
  d = d || {chain: [], enabled: false, auto_return: false, monitor: true};
  const chain = d.chain || [];
  $('foCount').textContent = chain.length + ' из ' + lastPresets.length
    + (chain.length >= FO_CHAIN_MAX ? ' · лимит ' + FO_CHAIN_MAX : '');
  renderFoInfo(d);
  $('foEnabled').disabled = !d.monitor || foBusy || !chain.length;
  if (!foBusy) $('foEnabled').checked = !!d.enabled;
  $('foAuto').disabled = !d.enabled || !chain.length || foBusy;
  if (!foBusy) $('foAuto').checked = !!d.auto_return;
  $('btnFoAll').disabled = foBusy
    || chain.length >= FO_CHAIN_MAX
    || !lastPresets.some(p => !chain.includes(p.name));
  renderFoSortPing();
}

async function foSaveState(enabled, chain, auto) {
  if (foBusy) return false;
  const focus = captureFocus();
  let saved = false;
  foBusy = true;
  clearChainDrag();
  renderFailover(foLast);
  renderPresets(lastPresets);
  try {
    applyFailover(await jput('/api/failover',
      {enabled: enabled, chain: chain, auto_return: auto}));
    saved = true;
  } catch (e) {
    flash(e.message, false);
    foBusy = false;  // иначе loadFailover() ниже выйдет по своему guard'у
    await loadFailover();
  } finally {
    foBusy = false;
    renderFailover(foLast);
    renderPresets(lastPresets);
    restoreFocus(focus);
  }
  return saved;
}

async function foToggle(name) {
  if (foBusy) return;
  const inChain = foChainArr.includes(name);
  if (!inChain && foChainArr.length >= FO_CHAIN_MAX) {
    flash('В цепочке уже ' + FO_CHAIN_MAX + ' пресетов', false);
    return;
  }
  if (inChain && name === activeName) {
    const ok = await askConfirm(
      'Активный пресет выйдет из цепочки — автофейловер не будет его защищать. Продолжить?',
      {ok: 'Убрать', danger: true});
    if (!ok) return;
  }
  const chain = inChain
    ? foChainArr.filter(n => n !== name) : foChainArr.concat(name);
  const enabled = foEnabled && chain.length > 0;
  await foSaveState(enabled, chain, enabled ? foAutoReturn : false);
}

async function foMoveTo(name, targetIndex) {
  if (!canReorderChain()) return false;
  const i = foChainArr.indexOf(name);
  if (i < 0 || targetIndex < 0 || targetIndex >= foChainArr.length || i === targetIndex) return false;
  const chain = foChainArr.slice();
  chain.splice(i, 1);
  chain.splice(targetIndex, 0, name);
  const saved = await foSaveState(foEnabled, chain, foEnabled ? foAutoReturn : false);
  if (saved) announce(name + ': позиция ' + (targetIndex + 1));
  return saved;
}

async function foMove(name, dir) {
  const i = foChainArr.indexOf(name);
  if (i < 0) return false;
  return foMoveTo(name, i + dir);
}

async function foAll() {
  if (foBusy) return;
  const add = lastPresets.map(p => p.name)
    .filter(n => !foChainArr.includes(n));
  let chain = foChainArr.concat(add);
  if (chain.length > FO_CHAIN_MAX) {
    chain = chain.slice(0, FO_CHAIN_MAX);
    flash('В цепочку влезли первые ' + FO_CHAIN_MAX + ' пресетов', false);
  }
  await foSaveState(foEnabled, chain, foEnabled ? foAutoReturn : false);
}

function sortChainByPing(chain, pings) {
  const alive = [];
  const rest = [];
  chain.forEach((name, i) => {
    const r = pings[name];
    if (r && r.ok && typeof r.ms === 'number') alive.push({name, ms: r.ms, i});
    else rest.push(name);
  });
  alive.sort((a, b) => a.ms - b.ms || a.i - b.i);
  return alive.map(item => item.name).concat(rest);
}

async function foSortPing() {
  if (!canReorderChain()) return;
  if (!foChainArr.some(name => presetPings[name] && presetPings[name].ok)) return;
  const sorted = sortChainByPing(foChainArr, presetPings);
  const ok = await askConfirm(
    'Переставить цепочку по пингу? Живые — по возрастанию задержки, '
    + 'недоступные и непроверенные — в конце. Активный пресет не переключится.',
    {ok: 'Переставить'});
  if (!ok) return;
  const saved = await foSaveState(foEnabled, sorted, foEnabled ? foAutoReturn : false);
  if (saved) announce('Цепочка упорядочена по пингу');
}

function renderFoSortPing() {
  const b = $('btnFoSortPing');
  if (!b) return;
  const alive = foChainArr.some(name => presetPings[name] && presetPings[name].ok);
  b.disabled = !canReorderChain() || !alive;
  b.title = !canReorderChain()
    ? 'Недоступно при непустом поиске, одном пресете или во время сохранения'
    : (alive
      ? 'Упорядочить цепочку по последнему TCP-пингу: живые — по возрастанию задержки, недоступные и непроверенные — в конце'
      : 'Сначала проверьте пинг: нет успешных результатов для цепочки');
}

function foRerender() {
  renderFailover(foLast);
  // список ещё не загружен (статус пришёл раньше /api/configs) — не подменять
  // skeleton пустым состоянием «Пресетов пока нет»
  if (lastPresets.length) renderPresets(lastPresets);
}

function clearChainDrag() {
  draggedPreset = null;
  document.querySelectorAll('#presetList .dragging, #presetList .drop-before, #presetList .drop-after')
    .forEach(row => row.classList.remove('dragging', 'drop-before', 'drop-after'));
}

function setupChainDnD() {
  const list = $('presetList');
  list.addEventListener('dragstart', (e) => {
    const row = e.target.closest('li.in-chain[data-preset-name]');
    if (!row || !chainDndEnabled()) {
      if (row) e.preventDefault();
      clearChainDrag();
      return;
    }
    draggedPreset = row.dataset.presetName;
    row.classList.add('dragging');
    if (e.dataTransfer) {
      e.dataTransfer.effectAllowed = 'move';
      e.dataTransfer.setData('text/plain', draggedPreset);
    }
  });
  list.addEventListener('dragover', (e) => {
    const row = e.target.closest('li.in-chain[data-preset-name]');
    if (!draggedPreset || !row || !chainDndEnabled()) return;
    e.preventDefault();
    const rect = row.getBoundingClientRect();
    const before = e.clientY < rect.top + rect.height / 2;
    list.querySelectorAll('.drop-before, .drop-after')
      .forEach(item => item.classList.remove('drop-before', 'drop-after'));
    row.classList.add(before ? 'drop-before' : 'drop-after');
    if (e.dataTransfer) e.dataTransfer.dropEffect = 'move';
  });
  list.addEventListener('drop', (e) => {
    const row = e.target.closest('li.in-chain[data-preset-name]');
    if (!draggedPreset || !row || !chainDndEnabled()) {
      clearChainDrag();
      return;
    }
    e.preventDefault();
    const rect = row.getBoundingClientRect();
    const before = e.clientY < rect.top + rect.height / 2;
    let targetIndex = Number(row.dataset.chainIndex) + (before ? 0 : 1);
    const fromIndex = foChainArr.indexOf(draggedPreset);
    if (targetIndex > fromIndex) targetIndex--;
    const name = draggedPreset;
    clearChainDrag();
    foMoveTo(name, targetIndex);
  });
  list.addEventListener('dragend', clearChainDrag);
  chainPointer.addEventListener('change', () => {
    clearChainDrag();
    renderPresets(lastPresets);
  });
}

// Правдивые сообщения о применении: restart.rc отдаёт PUT активного пресета
// и activate; rc===null — init-скрипта нет (рестарт пропущен), rc!==0 — сбой.
function restartFailed(rst) { return !!rst && typeof rst.rc === 'number' && rst.rc !== 0; }
function applyMsg(base, rst) {
  if (!rst) return base;                                  // не активный пресет
  if (typeof rst.rc !== 'number') return base + ' (init-скрипта нет — рестарт пропущен)';
  if (rst.rc !== 0) return base + ' — рестарт НЕ удался: ' + (rst.stderr || rst.stdout || ('rc=' + rst.rc));
  return base + ', сервис перезапущен';
}

async function save(ev) {
  if (ev) ev.preventDefault();
  if (saving) return; // Ctrl+S во время активного PUT не создаёт второй запрос
  if (current && !dirty) return; // нечего сохранять: не дёргаем restart активного
  saving = true;
  const btn = $('btnSave');
  const payload = formPayload();
  btn.textContent = 'Сохранение…';
  // Выключаем Save через chrome, пока он ещё видит фокус: иначе Chromium
  // сбросит его на <body>, а renderEditorChrome уведёт на заголовок.
  renderEditorChrome();
  try {
    if (current) {
      const oldName = current;
      const d = await jput('/api/configs/'+encodeURIComponent(current), payload);
      clearPresetChecks(oldName);
      clearPresetChecks(d.name);
      current = d.name;
      $('f_name').value = d.name;
      $('editorTitleText').textContent = 'Редактор — '+d.name;
      setHash(d.name);
      flash(applyMsg('Сохранено: '+d.name, d.restart), !restartFailed(d.restart));
    } else {
      await jpost('/api/configs', payload);
      current = payload.name;
      $('f_name').disabled = false;
      $('editorTitleText').textContent = 'Редактор — '+current;
      setHash(current);
      flash('Создан: '+current+' (не активен — нажмите «Сделать активным»)', true);
    }
    editorOriginalPayload = {...formPayload()};
    dirty = false;
    setEditorState();
    await refreshAll();
  } catch (e) { flash(e.message, false); }
  finally { saving = false; renderEditorChrome(); btn.textContent = 'Сохранить'; }
}

function formPayload() {
  return {
    name: $('f_name').value.trim(),
    upstream: $('f_upstream').value.trim(),
    username: $('f_username').value,
    // Показанный и не правленный пароль — не ввод: пустое значение значит «оставить прежний»
    password: $('f_password').value === revealedPw ? '' : $('f_password').value,
    log: $('f_log').value.trim(),
    host_resolver_rules: $('f_host_resolver_rules').value.trim(),
    extra_headers: $('f_extra_headers').value,
    insecure_concurrency: $('f_insecure_concurrency').value.trim(),
  };
}

async function activate(name) {
  const n = name || current;
  if (!n) return;
  const p = lastPresets.find(x => x.name === n);
  if (n === activeName || (p && isActivePreset(p))) {
    flash('Пресет уже активен', true);
    return;
  }
  let msg = '';
  if (dirty) msg += 'В форме есть несохранённые правки — активируется последняя сохранённая версия пресета.\n';
  if (lastStatus && lastStatus.active)
    msg += 'Прокси перезапустится, соединения оборвутся на несколько секунд.';
  if (msg && !(await askConfirm(msg, {ok: 'Активировать'}))) return;
  // Пока диалог был открыт, автофейловер мог уже сделать пресет активным:
  // повторный activate дал бы лишний restart.
  if (n === activeName || (p && isActivePreset(p))) {
    flash('Пресет уже активен', true);
    return;
  }
  if (activating) return;
  activating = true;
  renderEditorChrome(); // capture фокуса и disable — до запроса, одной точкой
  try {
    const d = await jpost('/api/configs/'+encodeURIComponent(n)+'/activate', null);
    flash(applyMsg('Активирован: '+n, d.restart), !restartFailed(d.restart));
    await refreshAll();
  } catch (e) { flash(e.message, false); }
  finally {
    activating = false;
    renderEditorChrome();
  }
}

async function del(name) {
  const n = name || current;
  if (!n) return;
  const p = lastPresets.find(x => x.name === n);
  if (n === activeName || (p && isActivePreset(p))) {
    flash('Активный пресет нельзя удалить — сначала переключитесь на другой.', false);
    return;
  }
  let msg = 'Удалить пресет ' + n + '?';
  if (foChainArr.includes(n)) msg += '\nОн также будет убран из цепочки фейловера.';
  if (!(await askConfirm(msg, {ok: 'Удалить', danger: true}))) return;
  try {
    await jdel('/api/configs/'+encodeURIComponent(n));
    clearPresetChecks(n);
    // current читаем после ответа, а не до: пока DELETE летел, могли открыть
    // другой пресет или новый черновик — такой редактор не закрываем.
    const wasCurrent = current === n;
    if (wasCurrent) hideEditor();
    flash('Удалён: '+n, true);
    await refreshAll();
    // Список перерисован без удалённой строки: фокус — на первую строку,
    // иначе он падал бы на <body>; пустой список уводит в поиск. Редактор,
    // открытый во время refreshAll, фокус не отбираем.
    if (wasCurrent && !isEditorOpen() && !focusFirstPresetRow()) $('search').focus();
  } catch (e) { flash(e.message, false); }
}

const SVC_VERBS = {start:'запущен', stop:'остановлен', restart:'перезапущен'};
async function svc(action) {
  // Фокус запоминаем до confirm/disabled: клик по действию мог уронить его на
  // <body>, когда все кнопки выключатся на время запроса.
  const focusStart = document.activeElement;
  const wasSvcFocus = !!(focusStart && focusStart.matches('[data-action="svc"]'));
  // Статус ещё не загружен: не знаем, запущен ли сервис, — destructive
  // действие вслепую не отправляем (кнопки до первого статуса disabled).
  if (!lastStatus) { flash('Статус сервиса ещё не загружен', false); return; }
  // Повторный старт уже работающего сервиса — не ошибка пользователя, а
  // недоступное действие: кнопка Start в этом состоянии скрыта, вызов тихо
  // игнорируем.
  if (action === 'start' && lastStatus.active) return;
  if (action !== 'start' && lastStatus.active) {
    const n = lastStatus.connections ? lastStatus.connections.established : null;
    const head = action === 'stop'
      ? 'Остановить прокси? Интернет через прокси пропадёт у всех устройств, которые им пользуются.'
      : 'Перезапустить прокси? Соединения через прокси оборвутся на несколько секунд.';
    const tail = n == null ? '' : '\nСейчас соединений через прокси: ' + n + '.';
    const ok = await askConfirm(head + tail, {
      ok: action === 'stop' ? 'Остановить' : 'Перезапустить',
      danger: action === 'stop',
    });
    if (!ok) return;
  }
  const buttons = Array.from(document.querySelectorAll('[data-action="svc"]'));
  svcBusy = true;
  buttons.forEach(b => { b.disabled = true; });
  try {
    const d = await jpost('/api/service/' + action, null);
    const failed = restartFailed(d);
    flash('Сервис ' + (SVC_VERBS[action] || action)
          + (failed ? ' — НЕ удался: ' + (d.stderr || d.stdout || ('rc=' + d.rc)) : ''),
          !failed);
    await refreshAll();
  } catch (e) { flash(e.message, false); }
  finally {
    svcBusy = false;
    renderServiceButtons(lastStatus || {}, true);
    // Фокус мог упасть на body, пока все кнопки были disabled; возвращаем
    // его, только если пользователь не ушёл сам и не открыт диалог.
    const ae = document.activeElement;
    const focusLost = !ae || ae === document.body || ae === focusStart;
    if (wasSvcFocus && focusLost && !document.querySelector('dialog[open]')) {
      const next = (focusStart && !focusStart.hidden && !focusStart.disabled)
        ? focusStart
        : [$('btnStart'), $('btnRestart'), $('btnStop'), $('btnE2e')]
            .find(b => b && !b.hidden && !b.disabled);
      if (next) next.focus();
    }
  }
}


async function panelRestart() {
  if (!(await askConfirm('Перезапустить саму панель? Страница перезагрузится, когда сервер поднимется.', {ok:'Перезапустить'}))) return;
  try {
    const r = await fetch('/api/panel/restart', {method:'POST', headers:CSRF});
    if (!(r.ok || r.status === 202)) {
      // 409 «не запустится после перезапуска» приходит JSON-ошибкой: показываем
      // её текст (рецепт), а не сырое тело; баннер с кнопкой ремонта поднимет
      // следующий же poll статуса
      let msg = await r.text();
      try { msg = JSON.parse(msg).error || msg; } catch { /* не JSON — как есть */ }
      flash(msg, false, 12000);
      pollStatus();
      return;
    }
  } catch (e) {
    flash('Не удалось отправить команду: '+e.message, false); return;
  }
  flash('Панель перезапускается…', true);
  // Ждём перехода «сервер упал → поднялся» (а не фиксированную паузу),
  // затем перезагружаем страницу, чтобы подхватить новые HTML/JS.
  let wentDown = false;
  const deadline = Date.now() + 30000;
  while (Date.now() < deadline) {
    await new Promise(res => setTimeout(res, 700));
    let up = false;
    try { up = (await fetch('/api/status', {cache:'no-store'})).ok; }
    catch (e) { /* сервер ещё лежит */ }
    if (!up) wentDown = true;
    else if (wentDown) { location.reload(); return; }
  }
  flash('Сервер не поднялся за 30с — обновите страницу вручную', false);
}

// --- Обновление панели из UI ------------------------------------------------
let upd = null; // ответ /api/update/check: {current, latest, available, notes, url, extensions}

async function checkUpdate(manual) {
  const btn = document.querySelector('[data-action="updateCheck"]');
  btn.disabled = true;
  try {
    upd = await jget('/api/update/check' + (manual ? '?force=1' : ''));
    renderUpdate();
    renderNavFlags();
    if (manual && !upd.error && !upd.available) flash('Обновлений нет — v'+upd.current+' свежая', true);
  } catch (e) {
    upd = null;
    renderUpdate(e.message);
    renderNavFlags();
    if (manual) flash('Не удалось проверить обновления: '+e.message, false);
  } finally { btn.disabled = false; }
}

function renderUpdate(err) {
  const info = $('updInfo'), btn = $('btnUpdCheck'), notes = $('btnUpdNotes');
  notes.hidden = true;
  btn.classList.add('solo');
  btn.classList.add('ghost');
  btn.textContent = 'Проверить обновления';
  btn.title = 'Сверить версию панели с последним релизом GitHub';
  if (!upd) {
    info.textContent = 'обновления: не проверены' + (err ? ' — '+err : '');
    return;
  }
  if (upd.error) { // GitHub недоступен с роутера — штатный случай, тихая строка
    info.textContent = 'обновления: не удалось проверить ('+upd.error+')';
    return;
  }
  if (upd.available) {
    info.innerHTML = 'доступна <b style="color:var(--acc)">v'+escapeHtml(upd.latest)+'</b>'
      + ' · установлена v'+escapeHtml(upd.current);
    notes.hidden = false;
    btn.classList.remove('solo');
    btn.classList.remove('ghost');
    btn.textContent = 'Обновить до v'+upd.latest;
    btn.title = 'Обновить панель — веб-панель перезапустится на несколько секунд, прокси не прервётся';
  } else {
    info.textContent = 'обновления: установлена последняя версия (v'+upd.current+')';
  }
}

function renderNotesExtensions() {
  const ext = upd && upd.extensions;
  const items = [];
  for (const e of (ext && ext.new) || [])
    items.push('Новое расширение: «' + (e.title || e.id) + '» (' + e.id + ')');
  for (const e of (ext && ext.updated) || [])
    items.push('Обновление: «' + (e.title || e.id) + '» ' + (e.from || '—') + ' → ' + e.to);
  $('notesExt').hidden = !items.length;
  $('notesExtList').innerHTML = items.map((line) => '<li>' + escapeHtml(line) + '</li>').join('');
}

function showNotes() {
  if (!upd) return;
  $('notesTitle').textContent = 'NaivePanel v'+upd.latest;
  $('notesBody').textContent = upd.notes || 'Описание релиза не заполнено — см. страницу релиза.';
  $('notesUrl').innerHTML = upd.url
    ? 'Полная заметка: <a style="color:var(--acc)" href="'+escapeHtml(upd.url)+'" target="_blank" rel="noopener">'+escapeHtml(upd.url)+'</a>'
    : '';
  renderNotesExtensions();
  $('notesDlg').showModal();
}

function resetUpdateDialog(showPanelLog) {
  $('updStatus').classList.remove('failed');
  $('updError').hidden = true;
  $('updError').textContent = '';
  $('btnUpdRetry').hidden = true;
  $('btnUpdRetry').disabled = false;
  $('btnUpdRetry').textContent = 'Проверить релиз и повторить';
  $('updLog').textContent = '';
  $('updPanelLog').textContent = '';
  $('updLogDetails').hidden = false;
  $('updLogDetails').open = true;
  $('updPanelLogDetails').hidden = !showPanelLog;
  $('updPanelLogDetails').open = false;
}

async function refreshUpdateRetry(checked = false) {
  const btn = $('btnUpdRetry');
  btn.hidden = false;
  btn.disabled = true;
  btn.textContent = 'Проверяю релиз…';
  if (!checked) await checkUpdate(true);
  if (!upd || upd.error) {
    btn.disabled = false;
    btn.textContent = 'Повторить проверку';
  } else if (upd.available) {
    btn.disabled = false;
    btn.textContent = 'Обновить до v' + upd.latest;
  } else {
    btn.textContent = 'Новой версии нет';
  }
}

async function retryUpdate() {
  const btn = $('btnUpdRetry');
  if (btn.disabled) return;
  btn.disabled = true;
  btn.textContent = 'Проверяю релиз…';
  await checkUpdate(true);
  await refreshUpdateRetry(true);
  if (upd && !upd.error && upd.available) await applyUpdate();
}

function showUpdateFailure(state, d, want) {
  $('updStatus').classList.add('failed');
  $('updMsg').textContent = 'Обновление до v' + want + ' не удалось';
  const reason = state.error || 'Установщик завершился с ошибкой — см. лог ниже';
  const code = Number.isInteger(state.exit_code) ? 'Код выхода: ' + state.exit_code + ' · ' : '';
  $('updError').textContent = code + reason + '. Подробности: '
    + String(d.log || '/opt/var/log/naivepanel-update.log');
  $('updError').hidden = false;
  $('updLogDetails').open = true;
  flash('Обновление не удалось — см. лог обновления', false);
  refreshUpdateRetry();  // без await: повторный apply здесь не запускается
}

async function applyUpdate() {
  if (!upd || !upd.available) return;
  const ok = await askConfirm(
    'Обновить панель до v'+upd.latest+'?\nВеб-панель перезапустится на несколько секунд; прокси (naive) продолжит работать без прерывания.',
    {ok:'Обновить'});
  if (!ok) return;
  let d;
  try { d = await jpost('/api/update/apply', null); }
  catch (e) { flash('Обновление не запущено: '+e.message, false); return; }
  const want = String(d.target || ('v'+upd.latest)).replace(/^v/, '');
  resetUpdateDialog(true);
  $('updTitle').textContent = 'Обновление панели';
  $('updMsg').textContent = 'Обновление до v'+want+'…';
  $('updDlg').showModal();
  flash('Обновление до v'+want+' запущено', true);
  // Детект завершения — на клиенте (state на сервере не переживает рестарт):
  // панель должна «упасть и подняться» с новой версией в /api/status.
  const t0 = Date.now(), deadline = t0 + 180000;
  let wentDown = false;
  for (;;) {
    await new Promise(res => setTimeout(res, 1000));
    let lg = null;
    try { lg = await jget('/api/update/log?lines=30'); renderUpdLog(lg); } catch (e) { /* рестарт панели */ }
    if (lg && lg.state && lg.state.phase === 'failed'
        && d.pid != null && d.attempt_started != null
        && lg.state.pid === d.pid && lg.state.started === d.attempt_started) {
      showUpdateFailure(lg.state, d, want);
      return;
    }
    let st = null;
    try { st = await (await fetch('/api/status', {cache:'no-store'})).json(); }
    catch (e) { wentDown = true; }
    // 15с-страховка от «рестарт проскочил между поллами»: смена версии и без
    // наблюдённого падения — успех; без смены версии ждём именно падения
    const changed = st && st.version !== upd.current;
    if (st && st.version === want && (wentDown || (changed && Date.now() - t0 > 15000))) {
      $('updMsg').textContent = 'Обновлено до v'+want+' — перезагружаю страницу…';
      setTimeout(() => location.reload(), 900);
      return;
    }
    if (Date.now() > deadline) {
      $('updMsg').textContent = 'v'+want+' не поднялась за 3 мин — лог ниже; подробности в '
        + String(d.log || '/opt/var/log/naivepanel-update.log');
      flash('Обновление не завершилось вовремя — см. лог обновления', false);
      return;
    }
  }
}

function renderUpdLog(d) {
  const pre = $('updLog');
  const txt = d.content || '(лог пока пуст)';
  if (pre.textContent !== txt) pre.textContent = txt;
  pre.scrollTop = pre.scrollHeight;
  // Хвост лога панели: при зависшем/умершем установщике причина — здесь
  const pp = $('updPanelLog');
  const ptxt = d.panel || '(пока пусто)';
  if (pp.textContent !== ptxt) pp.textContent = ptxt;
  pp.scrollTop = pp.scrollHeight;
}

// --- Бинарник naive: версия и обновление из UI -------------------------------
let nv = null; // ответ /api/naive/check: {version, tag, latest, available, target…}

async function checkNaive(manual) {
  const btn = $('btnNvCheck');
  btn.disabled = true;
  try {
    nv = await jget('/api/naive/check' + (manual ? '?force=1' : ''));
    renderNaive();
    renderNavFlags();
    if (manual && !nv.error && !nv.available)
      flash('Бинарник актуален: ' + (nv.tag || nv.version || '?'), true);
  } catch (e) {
    nv = null;
    renderNaive(e.message);
    renderNavFlags();
    if (manual) flash('Не удалось проверить бинарник: ' + e.message, false);
  } finally { btn.disabled = false; }
}

function renderNaive(err) {
  const info = $('nvInfo'), btn = $('btnNvCheck');
  btn.classList.add('solo');
  btn.classList.add('ghost');
  btn.textContent = 'Проверить обновления';
  btn.title = 'Сверить версию бинарника с последним релизом klzgrad/naiveproxy';
  if (!nv) {
    info.textContent = 'бинарник: не проверен' + (err ? ' — ' + err : '');
    return;
  }
  if (nv.error) { // GitHub недоступен — тихая строка, как у обновлений панели
    info.textContent = 'бинарник: не удалось проверить (' + nv.error + ')';
    return;
  }
  const tgt = nv.target ? ' · ' + escapeHtml(nv.target) : '';
  const cur = nv.tag || nv.version;
  if (!cur) { // бинарника нет — та же кнопка его устанавливает
    info.innerHTML = 'не установлен · доступен <b style="color:var(--acc)">'
      + escapeHtml(nv.latest || '?') + '</b>' + tgt;
    btn.classList.remove('ghost');
    btn.textContent = 'Установить';
    btn.title = 'Скачать и установить бинарник naive — прокси, если запущен, будет перезапущен';
    return;
  }
  if (nv.available) {
    info.innerHTML = escapeHtml(cur) + ' → доступен <b style="color:var(--acc)">'
      + escapeHtml(nv.latest) + '</b>' + tgt;
    btn.classList.remove('ghost');
    btn.textContent = 'Обновить';
    btn.title = 'Обновить бинарник naive — прокси перезапустится, соединения оборвутся на секунду';
  } else {
    info.textContent = 'бинарник: ' + cur + ' — актуален' + tgt;
  }
}

async function updateNaive() {
  if (!nv || !nv.latest) return;
  const missing = !nv.tag && !nv.version;
  const ok = await askConfirm(missing
    ? 'Установить бинарник naive ' + nv.latest + '?\nПрокси, если запущен, будет перезапущен.'
    : 'Обновить бинарник naive до ' + nv.latest + '?\nПрокси перезапустится — соединения оборвутся на секунду.',
    {ok: missing ? 'Установить' : 'Обновить'});
  if (!ok) return;
  const btn = $('btnNvCheck');
  btn.disabled = true;
  let d;
  try { d = await jpost('/api/naive/update', null); }
  catch (e) { flash('Обновление бинарника не запущено: ' + e.message, false); btn.disabled = false; return; }
  resetUpdateDialog(false);  // naive
  $('updTitle').textContent = 'Обновление бинарника naive';
  $('updMsg').textContent = 'Бинарник naive → ' + d.target + '…';
  $('updDlg').showModal();
  flash('Обновление бинарника до ' + d.target + ' запущено', true);
  // Панель при этом живёт: завершение видно в state, падений сервера ждать не надо
  const deadline = Date.now() + 600000; // 3.5МБ на медленном линке
  for (;;) {
    await new Promise(res => setTimeout(res, 2000));
    let st = null;
    try { st = await jget('/api/naive/status?lines=40'); } catch (e) { /* сеть мигнула */ }
    if (st) {
      const txt = st.content || '(лог пока пуст)';
      if ($('updLog').textContent !== txt) $('updLog').textContent = txt;
      $('updLog').scrollTop = $('updLog').scrollHeight;
      const phase = st.state && st.state.phase;
      if (phase === 'done') {
        $('updMsg').textContent = 'Бинарник обновлён: ' + (st.state.version || st.state.target || '');
        // бинарник заменён, но рестарт мог упасть — это не успех (REL-05)
        const rrc = st.state.restart_rc;
        if (typeof rrc === 'number' && rrc !== 0) {
          flash('Бинарник обновлён, но рестарт НЕ удался (rc=' + rrc + ') — проверьте статус сервиса', false);
        } else {
          flash('Бинарник naive обновлён' + (st.state.restarted ? ' — сервис перезапущен' : ''), true);
        }
        $('updDlg').close();
        await checkNaive(true);
        await refreshAll();
        btn.disabled = false;
        return;
      }
      if (phase === 'failed') {
        $('updMsg').textContent = 'Ошибка: ' + (st.state.error || 'см. лог ниже');
        flash('Обновление бинарника не удалось — см. лог', false);
        btn.disabled = false;
        return;
      }
    }
    if (Date.now() > deadline) {
      $('updMsg').textContent = 'Не завершилось за 10 мин — лог ниже; подробности в '
        + String(d.log || '/opt/var/log/naivepanel-naive.log');
      flash('Обновление бинарника не завершилось вовремя', false);
      btn.disabled = false;
      return;
    }
  }
}

// --- Откат версий: панель и бинарник из бэкапов -------------------------------
let rb = null; // ответ /api/rollback: {current, panel:[{version,size,ts}], binary}

function fmtBytes(n) {
  if (!n) return '0 Б';
  const units = ['Б', 'КБ', 'МБ', 'ГБ'];
  let i = 0;
  while (n >= 1024 && i < units.length - 1) { n /= 1024; i++; }
  return (i === 0 ? String(n) : n.toFixed(1).replace('.', ',')) + ' ' + units[i];
}

async function loadRollback() {
  try { rb = await jget('/api/rollback'); }
  catch (e) { rb = null; }
  renderRollback();
}

function renderRollback() {
  const info = $('rbInfo');
  if (!rb) { info.textContent = 'откат: список версий недоступен'; return; }
  const panelBackups = rb.panel || [];
  const total = panelBackups.reduce((s, v) => s + v.size, 0);
  const b = rb.binary || {};
  const panelTxt = panelBackups.length
    ? panelBackups.length + ' (' + fmtBytes(total) + ')'
    : 'нет';
  const binTxt = b.present ? (b.tag || 'версия неизвестна') : 'бэкапа нет';
  info.textContent = 'бэкапы — панель: ' + panelTxt + ' · naive: ' + binTxt;
  $('rbCur').textContent = 'текущая версия панели: v' + (rb.current || '?');
  $('rbBinInfo').textContent = b.present
    ? 'Бинарник naive: ' + (b.tag || 'версия неизвестна') + ' · ' + fmtBytes(b.size)
    : 'Бинарник naive: бэкапа нет';
  $('btnRbBin').hidden = !b.present;
  const curName = 'v' + (rb.current || '');
  const firstOk = (rb.panel || []).find(v => v.version !== curName);
  $('btnRbDo').disabled = !firstOk;  // выбирать нечего — и кнопки жать незачем
  $('rbList').innerHTML = (rb.panel || []).map(v => {
    // бэкап текущей версии (остаётся после отката как «путь назад») — откат
    // на неё бессмыслен, сервер ответит 400: строку показываем, но глушим
    const isCur = v.version === curName;
    const checked = !isCur && firstOk !== undefined && v.version === firstOk.version;
    return '<label class="rbrow"' + (isCur ? ' style="opacity:.5;cursor:default"' : '') + '>'
      + '<input type="radio" name="rbVer" value="' + escapeHtml(v.version) + '"'
      + (isCur ? ' disabled' : (checked ? ' checked' : '')) + '>'
      + '<span class="rbname">' + escapeHtml(v.version)
      + (isCur ? ' <span style="color:var(--mut);font-size:12px">— текущая</span>' : '') + '</span>'
      + '<span class="rbmeta">' + fmtBytes(v.size) + '</span>'
      + '<button type="button" class="del" aria-label="Удалить бэкап '
      + escapeHtml(v.version) + '" title="Удалить бэкап ' + escapeHtml(v.version)
      + '" data-action="rbDel" data-arg="' + escapeHtml(v.version) + '">✕</button></label>';
  }).join('') || '<p style="margin:4px 0;font-size:12px;color:var(--mut)">'
    + 'бэкапов панели нет — появятся после первого обновления</p>';
}

async function openRollback() {
  await loadRollback();
  $('rbDlg').showModal();
}

function rbSelected() {
  const el = document.querySelector('input[name="rbVer"]:checked');
  return el ? el.value : null;
}

async function rollbackPanel() {
  const ver = rbSelected();
  if (!ver || !rb) return;
  const ok = await askConfirm(
    'Откатить панель на ' + ver + '?\nВеб-панель перезапустится; прокси продолжит '
    + 'работать. Текущая версия v' + rb.current + ' тоже сохранится в бэкап — откат обратим.',
    {ok: 'Откатить', danger: true});
  if (!ok) return;
  let d;
  try { d = await jpost('/api/rollback', {panel: ver}); }
  catch (e) { flash('Откат не запущен: ' + e.message, false); return; }
  $('rbDlg').close();
  // тот же диалог и цикл ожидания, что у обновления: панель должна упасть и
  // подняться уже старым кодом — ловим смену версии в /api/status
  const want = String(d.target || ver).replace(/^v/, '');
  resetUpdateDialog(true);  // rollback
  $('updTitle').textContent = 'Откат панели';
  $('updMsg').textContent = 'Откат панели на v' + want + '…'
    + (d.warning ? ' — ' + d.warning : '');
  $('updDlg').showModal();
  if (d.warning) flash(d.warning, false, 12000);
  else flash('Откат до v' + want + ' запущен', true);
  if (d.warning) flashAfterReload(d.warning, false);
  const t0 = Date.now(), deadline = t0 + 120000; // файлы локальные — 2 мин за глаза
  let wentDown = false;
  for (;;) {
    await new Promise(res => setTimeout(res, 1000));
    try { renderUpdLog(await jget('/api/update/log?lines=30')); } catch (e) { /* рестарт панели */ }
    let st = null;
    try { st = await (await fetch('/api/status', {cache:'no-store'})).json(); }
    catch (e) { wentDown = true; }
    if (st && st.version === want && (wentDown || Date.now() - t0 > 15000)) {
      $('updMsg').textContent = 'Откачено на v' + want + ' — перезагружаю страницу…';
      setTimeout(() => location.reload(), 900);
      return;
    }
    if (Date.now() > deadline) {
      $('updMsg').textContent = 'v' + want + ' не поднялась за 2 мин — лог ниже; подробности в '
        + String(d.log || '/opt/var/log/naivepanel-update.log');
      flash('Откат не завершился вовремя — см. лог обновления', false);
      return;
    }
  }
}

async function rollbackBinary() {
  if (!rb || !rb.binary || !rb.binary.present) return;
  const ok = await askConfirm(
    'Откатить бинарник naive на ' + (rb.binary.tag || 'предыдущую версию') + '?\n'
    + 'Прокси перезапустится — соединения оборвутся на секунду.',
    {ok: 'Откатить', danger: true});
  if (!ok) return;
  let d;
  try { d = await jpost('/api/rollback', {binary: true}); }
  catch (e) { flash('Откат бинарника не удался: ' + e.message, false); return; }
  // рестарт после отката мог упасть — не выдаём за успех (REL-05)
  const rrc = d.restart_rc;
  if (typeof rrc === 'number' && rrc !== 0) {
    flash('Бинарник откачен на ' + (d.restored || '?')
          + ', но рестарт НЕ удался (rc=' + rrc + ') — проверьте сервис', false);
  } else {
    flash('Бинарник откачен на ' + (d.restored || '?')
          + (d.restarted ? ' — сервис перезапущен' : ''), true);
  }
  if (d.warning) flash(d.warning, false, 12000);
  await loadRollback();
  await checkNaive(true);
  await refreshAll();
}

async function rbDelete(ver) {
  if (!ver) return;
  const ok = await askConfirm('Удалить бэкап ' + ver + '? Вернуть его будет нельзя.',
                              {ok: 'Удалить', danger: true});
  if (!ok) return;
  try { await jdel('/api/rollback/' + encodeURIComponent(ver)); }
  catch (e) { flash('Не удалено: ' + e.message, false); return; }
  flash('Бэкап ' + ver + ' удалён', true);
  await loadRollback();
}

async function rbCleanup() {
  if (!rb) return;
  if ((rb.panel || []).length <= 1) { flash('Других бэкапов нет', true); return; }
  const keep = rb.panel[0].version, n = rb.panel.length - 1;
  const ok = await askConfirm('Оставить только ' + keep + ' и удалить остальные бэкапы (' + n + ')?',
                              {ok: 'Удалить', danger: true});
  if (!ok) return;
  let d;
  try { d = await jpost('/api/rollback/cleanup', {keep: 1}); }
  catch (e) { flash('Не получилось: ' + e.message, false); return; }
  flash('Удалено бэкапов: ' + (d.removed || []).length, true);
  await loadRollback();
}

let lastLog = null;   // кэш — не трогаем DOM, если контент не изменился
let logStuck = true;  // «прилип» к низу лога — автоскролл только когда true
let logErrOnly = false; // показывать только ошибки/предупреждения

// Источник лога: 'proxy' (naiveproxy.log) | 'panel' (naivepanel.log) |
// 'audit' (audit.jsonl — журнал действий, SEC-08). Выбор переживает
// перезагрузку страницы, как и тема.
const LOG_SRC_KEY = 'naivepanel-logsrc';
const LOG_SRC_LABEL = {
  proxy: 'Лог прокси (naiveproxy.log), последние записи',
  panel: 'Лог панели (naivepanel.log), последние записи',
  audit: 'Журнал аудита (audit.jsonl), последние записи',
};
const LOG_SRC_FILE = {proxy: 'naiveproxy.log', panel: 'naivepanel.log',
                      audit: 'audit.jsonl'};
let logSrc = 'proxy';
try {
  if (['panel', 'audit'].includes(localStorage.getItem(LOG_SRC_KEY)))
    logSrc = localStorage.getItem(LOG_SRC_KEY);
} catch (e) { /* приватный режим — остаёмся на дефолте */ }

function renderLogSrc() {
  for (const [id, src] of [['btnSrcProxy','proxy'], ['btnSrcPanel','panel'],
                           ['btnSrcAudit','audit']]) {
    const b = $(id), on = src === logSrc;
    b.setAttribute('aria-pressed', String(on));
    b.classList.toggle('on', on);
  }
  // Источник меняется без перезагрузки: статическая подпись «Лог» уточняется
  // здесь, иначе скринридер считает оба лога одним и тем же.
  $('log').setAttribute('aria-label', LOG_SRC_LABEL[logSrc]);
}

function setLogSrc(src) {
  // Без связи новый источник не загрузится, а старый контент остался бы
  // под новой подписью — источник не переключаем.
  if (offline) { flash('Нет связи с панелью — источник лога недоступен', false); return; }
  if (src === logSrc) return;
  logSrc = src;
  try { localStorage.setItem(LOG_SRC_KEY, src); } catch (e) { /* приватный режим */ }
  lastLog = null;   // форсируем перерисовку другим контентом
  logStuck = true;  // новый источник — снова прилипаем к низу
  renderLogSrc();
  loadLog();
}

// naive/Chromium пишет уровни в формате [pid:ERROR:…]; подсветим их.
const LOG_ERR = /\b(ERROR|FATAL|PANIC)\b/, LOG_WARN = /\b(WARNING|WARN)\b/;
function renderLog(content) {
  // сервер уже замаскировал креды; здесь — экранирование и подсветка уровней
  const lines = content.split('\n');
  const shown = logErrOnly ? lines.filter(l => LOG_ERR.test(l) || LOG_WARN.test(l)) : lines;
  $('log').innerHTML = shown.map(l => {
    const cls = LOG_ERR.test(l) ? ' class="lvl-err"' : (LOG_WARN.test(l) ? ' class="lvl-warn"' : '');
    return '<span'+cls+'>'+escapeHtml(l)+'</span>';
  }).join('\n');
}

function toggleLogFilter() {
  logErrOnly = !logErrOnly;
  const b = $('btnLogFilter');
  b.setAttribute('aria-pressed', String(logErrOnly));
  b.classList.toggle('on', logErrOnly);
  lastLog = null;           // форсируем перерисовку
  loadLog();
}

function downloadLog() {
  const blob = new Blob([lastLog || ''], {type:'text/plain'});
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = LOG_SRC_FILE[logSrc];
  a.click();
  // отложенный revoke: синхронный может оборвать загрузку в Safari/Firefox
  setTimeout(() => URL.revokeObjectURL(a.href), 0);
}

async function copyText(text) {
  if (navigator.clipboard?.writeText) {
    await navigator.clipboard.writeText(text);
  } else {
    // http-LAN: Clipboard API недоступен вне secure context — fallback
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    const ok = document.execCommand('copy');
    ta.remove();
    if (!ok) throw new Error('execCommand copy failed');
  }
}

async function copyLog() {
  try {
    await copyText(lastLog || '');
    flash('Лог скопирован', true);
  } catch (e) { flash('Не удалось скопировать: ' + e.message, false); }
}

// Адрес PAC для настроек устройства: панели достаточно знать свой origin —
// путь фиксированный. URL показываем во flash: если панель открыта по
// 127.0.0.1, для чужих устройств он бесполезен (нужен адрес роутера).
async function copyPac() {
  const url = location.origin + '/proxy.pac';
  try {
    await copyText(url);
    flash('Скопировано: ' + url + ' — вставьте в настройки автопрокси устройства', true);
  } catch (e) { flash('Не удалось скопировать: ' + e.message, false); }
}

async function loadLog() {
  if (offline) return; // связь уже помечена offline — прошлый лог не трогаем
  let content;
  try {
    const r = await jget('/api/logs?lines=100&src='+logSrc);
    content = r.content || '(пусто)';
  } catch (e) {
    // transient-сбой не затирает прочитанный лог; без кэша показываем
    // по-русски, без внутреннего «log error» и браузерного Failed to fetch
    if (lastLog) return;
    content = isConnError(e) ? 'Нет связи с панелью' : 'log error: '+e.message;
  }
  if (content !== lastLog) {
    lastLog = content;
    renderLog(content);
  }
  if (logStuck) $('log').scrollTop = $('log').scrollHeight;
}

// Импорт: файл экспорта содержит proxy-URI с паролями — креды переносятся.
$('importFile').addEventListener('change', async () => {
  const f = $('importFile').files[0];
  $('importFile').value = ''; // повторный выбор того же файла тоже срабатывает
  if (!f) return;
  try {
    const d = await jpost('/api/configs/import', JSON.parse(await f.text()));
    const parts = ['импортировано: ' + (d.imported.join(', ') || '—')];
    for (const s of d.skipped) parts.push('пропущен ' + s.name + ' — ' + s.reason);
    // блок фейловера в файле — часть импорта: показываем, применился ли он
    let tail = '';
    if (d.failover && d.failover.applied) tail = ' · фейловер: применён';
    else if (d.failover && d.failover.reason
             && d.failover.reason !== 'no failover block')
      tail = ' · фейловер: ' + d.failover.reason;
    const foApplied = !!(d.failover && d.failover.applied);
    flash(parts.join('\n') + tail, d.imported.length > 0 || foApplied, 12000);
    // failover-only импорт тоже должен появиться сразу, не ждём поллинг
    if (d.imported.length || foApplied) await refreshAll();
  } catch (e) { flash('Импорт не удался: ' + e.message, false); }
});

$('search').addEventListener('input', () => renderPresets(lastPresets));
$('editor').addEventListener('input', () => { dirty = true; setEditorState(); });
// Известная схема + URL-безопасные символы (креды/путь/query) либо голый host.
const UP_OK = /^(https?:\/\/|quic:\/\/)[A-Za-z0-9._~%!$&'()*+,;=:@\/?#\-\[\]]+$|^[A-Za-z0-9.\-\[\]:]+$/;
function validateUpstream() {
  const v = $('f_upstream').value.trim();
  const bad = v.length > 0 && !UP_OK.test(v);
  $('upHint').classList.toggle('show', bad);
  $('f_upstream').setAttribute('aria-invalid', bad ? 'true' : 'false');
}
$('f_upstream').addEventListener('input', validateUpstream);
window.addEventListener('beforeunload', (e) => { if (dirty) { e.preventDefault(); e.returnValue = ''; } });

// Горячие клавиши: Ctrl/Cmd+S — сохранить, «/» — поиск. Esc обрабатывает
// нативный cancel диалога редактора (см. обработчик #presetDlg).
// e.code — физическая клавиша: Ctrl+S работает и в русской раскладке («ы»),
// e.key остаётся fallback для браузеров без KeyboardEvent.code.
// Alt+1…6 — разделы (через hash: тот же dirty-guard, что у клика по ссылке).
// В поле ввода или при открытом диалоге не перехватываем: на macOS Alt+цифра
// печатает символ, а фон модального диалога инертен.
function viewShortcut(e) {
  if (!e.altKey || e.ctrlKey || e.metaKey || e.shiftKey || !/^Digit[1-6]$/.test(e.code)) return null;
  if (/^(INPUT|TEXTAREA|SELECT)$/.test(e.target.tagName) || document.querySelector('dialog[open]')) return null;
  return VIEWS[Number(e.code.slice(5)) - 1];
}
document.addEventListener('keydown', (e) => {
  const view = viewShortcut(e);
  if (view) { e.preventDefault(); location.hash = '#' + view; return; }
  if ((e.ctrlKey || e.metaKey) && (e.code === 'KeyS' || e.key.toLowerCase() === 's')) {
    // поверх редактора может стоять диалог локального входа — Ctrl+S не про редактор
    if (isEditorOpen() && !$('listenerDlg').open) { e.preventDefault(); save(null); }
    return;
  }
  if ((e.code === 'Slash' || e.key === '/') && !e.ctrlKey && !e.metaKey
      && !/^(INPUT|TEXTAREA)$/.test(e.target.tagName)) {
    if (isEditorOpen()) return; // фон диалога инертен — не уводим фокус из формы
    e.preventDefault(); $('search').focus();
    return;
  }
});

// Следим за «прилипанием»: пользователь у самого низа → автоскролл включён,
// проскроллил вверх читать → выключен, пока не вернётся вниз.
$('log').addEventListener('scroll', () => {
  const pre = $('log');
  logStuck = pre.scrollTop + pre.clientHeight >= pre.scrollHeight - 20;
});

// Автообновление лога и статуса: раз в 3с, только на видимой вкладке.
setInterval(() => { if (!authChanged && !document.hidden) { loadLog(); pollStatus(); } }, 3000);
// Высота offline-баннера зависит от переноса текста — пересчитываем при ресайзе.
addEventListener('resize', () => { if (offline) syncBannerHeight(); });
document.addEventListener('visibilitychange', () => {
  if (authChanged) return; // пароль уже сменён — старыми кредами не поллим
  if (!document.hidden) { loadLog(); pollStatus(); loadSpark(); }
});
// История E2E меняется раз в интервал монитора — свой медленный таймер
setInterval(() => { if (!authChanged && !document.hidden) loadSpark(); }, 30000);

// Делегирование кликов: inline-обработчики запрещены nonce-CSP.
const ACTIONS = {
  theme: () => toggleTheme(),
  svc: (arg) => svc(arg),
  newPreset: () => newPreset(),
  closeEditor: () => closeEditor(),
  quickImport: () => quickImport(),
  copyPac: () => copyPac(),
  import: () => $('importFile').click(),
  foToggle: (arg) => foToggle(arg),
  foAll: () => foAll(),
  foSortPing: () => foSortPing(),
  pingAll: () => pingAllPresets(),
  togglePresetData: () => togglePresetData(),
  presetE2E: (arg) => presetE2E(arg),
  foUp: (arg) => foMove(arg, -1),
  foDown: (arg) => foMove(arg, 1),
  panelRestart: () => panelRestart(),
  extApply: () => extApply(),
  extOpen: (arg) => extOpen(arg),
  rtFix: () => runtimeRepair(),
  rtRecheck: () => runtimeRecheck(),
  // одна кнопка на поток: есть обновление → применить, нет → перепроверить
  updateCheck: () => (upd && upd.available) ? applyUpdate() : checkUpdate(true),
  updateRetry: () => retryUpdate(),
  updateNotes: () => showNotes(),
  naiveCheck: () => (nv && nv.latest && (nv.available || !(nv.tag || nv.version)))
    ? updateNaive() : checkNaive(true),
  rollbackOpen: () => openRollback(),
  rbBin: () => rollbackBinary(),
  rbDo: () => rollbackPanel(),
  rbDel: (arg) => rbDelete(arg),
  rbKeep: () => rbCleanup(),
  rbClose: () => $('rbDlg').close(),
  pwOpen: () => openPassword(),
  pwClose: () => $('pwDlg').close(),
  listenersOpen: () => openListenerDialog(),
  listenersClose: () => $('listenerDlg').close(),
  listenerDropMissing: () => dropMissingListeners(),
  listenerBannerSetup: () => openListenerDialog(),
  listenerBannerAck: () => ackListenerNotice(),
  dupClose: () => $('dupDlg').close(),
  logout: () => doLogout(),
  tgTest: () => testTelegram(),
  tgOff: () => offTelegram(),
  select: (arg) => selectPreset(arg),
  presetMenu: (arg) => openPresetMenu(arg),
  focusQuick: () => { $('quickUri').scrollIntoView({block:'center'}); $('quickUri').focus(); },
  activate: (arg) => activate(arg),
  duplicate: (arg) => dupPreset(arg),
  del: (arg) => del(arg),
  probe: () => probeUpstream(),
  e2e: () => checkProxy(),
  togglePw: () => togglePw(),
  loadLog: () => loadLog(),
  logFilter: () => toggleLogFilter(),
  logSrc: (arg) => setLogSrc(arg),
  logDownload: () => downloadLog(),
  logCopy: () => copyLog(),
  retry: () => retryAll(),
  skipToContent: () => skipToContent(),
};

document.addEventListener('click', (e) => {
  const el = e.target.closest('[data-action]');
  if (!el) return;
  const fn = ACTIONS[el.dataset.action];
  if (!fn) return;
  e.preventDefault();
  // Меню — модальный dialog: закрываем его до действия, иначе следующий
  // диалог (confirm при удалении/цепочке) откроется поверх него.
  const menu = $('presetMenuDlg');
  if (menu.open && el.closest('#presetMenuDlg')) menu.close();
  fn(el.dataset.arg);
});

// Переключатели строк расширений: change (не делегированный клик) меняет
// локальное желаемое состояние; список перерисовывается и возвращает фокус.
$('extBlock').addEventListener('change', (e) => {
  const box = e.target && e.target.closest ? e.target.closest('[data-ext-toggle]') : null;
  if (!box) return;
  extToggle(box.dataset.extToggle, box.checked);
});

$('editor').addEventListener('submit', save);
$('listenerForm').addEventListener('submit', (e) => {
  e.preventDefault();
  saveListeners();
});
$('listenerDlg').addEventListener('cancel', (e) => {
  e.preventDefault();
  $('listenerDlg').close();
});
$('listenerDlg').addEventListener('change', (e) => {
  if (e.target.id === 'listenerShowWan') {
    rerenderListenerRowsWithEdits();
    return;
  }
  if (e.target.id === 'listenerSamePort') {
    if (e.target.checked) syncSamePorts();
    return;
  }
  if (e.target.matches('[data-listener-pick]')) {
    updateListenerGroup(e.target.closest('.listener-group'));
    if (e.target.checked && $('listenerSamePort').checked) syncSamePorts();
  }
});
$('listenerDlg').addEventListener('input', (e) => {
  if (!e.target.matches('[data-listener-port]') || !$('listenerSamePort').checked) return;
  const binding = e.target.closest('.listener-binding');
  if (binding) applySamePortFrom(binding);
});
$('listenerDlg').addEventListener('click', (e) => {
  const add = e.target.closest('[data-listener-add]');
  if (add) { addListenerBinding(add.closest('.listener-group')); return; }
  const del = e.target.closest('[data-listener-remove]');
  if (del) removeListenerBinding(del);
});
// Enter в строке подключения — тот же «→ пресет» (paste → Enter → редактор)
$('quickUri').addEventListener('keydown', (e) => {
  if (e.key === 'Enter') { e.preventDefault(); quickImport(); }
});
$('foEnabled').addEventListener('change', (e) => {
  if (!foChainArr.length) { e.target.checked = false; return; }
  foSaveState(e.target.checked, foChainArr,
              e.target.checked ? foAutoReturn : false);
});
$('foAuto').addEventListener('change', (e) => {
  foSaveState(foEnabled, foChainArr, e.target.checked);
});

$('secNav').addEventListener('click', (e) => {
  const link = e.target.closest('a[data-view]');
  if (!link) return;
  e.preventDefault();
  const hash = '#' + link.dataset.view;
  if (location.hash === hash) syncRoute();
  else location.hash = hash;
});
window.addEventListener('hashchange', queueSyncRoute);
window.addEventListener('popstate', queueSyncRoute);

// Skip-link без hash-якоря: «#main» ушёл бы в роутер и открыл бы «Обзор».
function skipToContent() {
  const title = document.querySelector('[data-view-panel]:not([hidden]) [data-view-title]');
  if (title) title.focus();
}

// Tab из заголовка диалога идёт в первый контрол формы, минуя ✕ (закрытие —
// Esc, Shift+Tab с первого поля или обход по кругу); вёрстку шапки не трогаем.
function skipCloseOnTab(title, first) {
  title.addEventListener('keydown', (e) => {
    if (e.key !== 'Tab' || e.shiftKey) return;
    const target = first();
    if (!target || target.disabled) return;
    e.preventDefault();
    target.focus();
  });
}
skipCloseOnTab($('editorTitle'), () => $('btnListenerEdit'));
skipCloseOnTab($('listenerTitle'), () => $('listenerDlg').querySelector('[data-listener-pick]'));

// Старт — после всех скриптов страницы: скрипты расширений (static/ext_<id>.js)
// шаблон ставит после app.js, и каждый регистрируется в NaivePanel.ext() при
// исполнении. DOMContentLoaded приходит, когда они выполнились, — тогда ядро
// берётся за опрос и вызывает уже зарегистрированные хуки расширений.
function boot() {
  try {
    const pendingFlash = JSON.parse(sessionStorage.getItem('npFlashAfterReload') || 'null');
    if (pendingFlash && pendingFlash.msg) {
      sessionStorage.removeItem('npFlashAfterReload');
      flash(pendingFlash.msg, pendingFlash.ok);
    }
  } catch (e) { /* storage недоступен или битый JSON */ }
  setupChainDnD();
  renderLogSrc();
  document.addEventListener('close', (e) => extRestoreOpenFocus(e.target), true);
  refreshAll();
  // Тихий авто-check после первичной загрузки: если есть обновление — бейдж,
  // нет или сеть недоступна — тихая строка в секции «Панель», без тостов.
  setTimeout(() => checkUpdate(false), 1500);
  // Бинарник naive проверяем следом — тем же паттерном, без тостов
  setTimeout(() => checkNaive(false), 2500);
  // Сводка бэкапов для строки «откат: …» — тоже тихо
  setTimeout(() => loadRollback(), 3500);
  setTimeout(loadNotify, 1000);
  setTimeout(loadSysSettings, 1000);
  extShowResult();
  if (extStore(EXT_OP_KEY)) extWatch();   // страницу перезагрузили, а операция ещё идёт
  syncRoute();
}
if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', boot, {once:true});
else boot();
