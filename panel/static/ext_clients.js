// Расширение «clients» — «Устройства и XKeen»: кто из клиентов роутера ходит
// через XKeen. Открывается собственным диалогом из раздела «Расширения».
//
// Скрипт расширения: шаблон подключает его после app.js, и всё нужное от ядра
// приходит через NaivePanel.ext() (docs/EXTENSIONS.md). Имена закрыты в IIFE:
// глобальная область у классических скриптов общая с ядром и другими
// расширениями.
//
// XKeen перехватывает трафик по метке политики доступа Keenetic, поэтому
// переключатель — это policy устройства в роутере (panel/ext_clients.py, через
// RCI). Ядро XKeen не перезапускается, но соединения устройства рвутся — отсюда
// подтверждение в обе стороны. Снимок стоит трёх запросов к роутеру: в 3-секундный
// опрос не входит, читается при открытии диалога, по «Обновить» и после переключения.

(function () {
  let clientsData = null;     // последний GET /api/ext/clients — устройства и политика XKeen
  let clientsBusy = false;    // летит PUT — чекбоксы выключены
  let clientsOpening = false; // диалог открывается (загружается список) — без повторного входа
  let lastClientsKey = '';    // ключ данных списка: не перерисовывать без изменений (фокус)

  // Диалог — тот же каркас, что #listenerDlg ядра (.edlg-*), но формы внутри
  // нет: каждая строка применяется сама (PUT /api/ext/clients/<mac>).
  const CLOSE = '<svg class="ic" viewBox="0 0 16 16" fill="none" stroke="currentColor"'
    + ' stroke-width="2" stroke-linecap="round" aria-hidden="true">'
    + '<path d="M4 4l8 8M12 4l-8 8"/></svg>';
  const DIALOG = '<dialog id="clientsDlg" aria-labelledby="clientsTitle" aria-describedby="clientsState">'
    + '<div class="edlg-head">'
    + '<h2 id="clientsTitle" tabindex="-1">Устройства и XKeen</h2>'
    + '<button type="button" class="close" id="btnClientsCancel" data-action="clientsClose"'
    + ' aria-label="Закрыть" title="Закрыть (Esc)">' + CLOSE + '</button>'
    + '</div>'
    + '<div class="edlg-body">'
    + '<p id="clientsWarn" class="hint" role="status" hidden></p>'
    + '<p id="clientsState" class="hint"></p>'
    + '<ul class="clients" id="clientList" aria-label="Устройства в сети" aria-busy="false"></ul>'
    + '</div>'
    + '<div class="edlg-foot">'
    + '<p id="clientsMsg" class="hint" role="status" style="min-height:16px;margin:0 0 var(--sp-2)"></p>'
    + '<div class="dlg-actions">'
    + '<button type="button" class="ghost" data-action="clientsReload" id="btnClientsReload"'
    + ' title="Перечитать устройства и их политики из роутера">Обновить</button>'
    + '<button type="button" class="ghost" data-action="clientsClose">Закрыть</button>'
    + '</div></div></dialog>';

  // Технические ключи ошибок (abort(description) в panel/ext_clients.py) → текст.
  const ERRORS = {
    'keenetic unavailable': 'API роутера (RCI) не отвечает — переключить устройство не вышло.',
    'keenetic token required': 'API роутера требует токен доступа. Задайте NAIVEPANEL_KEENETIC_TOKEN в panel.conf и перезапустите панель.',
    'keenetic policy not found': 'В роутере нет политики доступа XKeen — переключать нечего.',
    'xkeen not installed': 'XKeen не установлен.',
    'device not found': 'Устройство не найдено — обновите список.',
    'invalid mac': 'Некорректный MAC-адрес устройства.',
    'enabled must be true or false': 'Нужен флаг enabled (true или false).',
  };

  // Ошибки с технической строкой за префиксом; null — не наше сообщение.
  function errorText(msg) {
    // отказ роутера: за префиксом — техническая строка от ndm
    const refusedPrefix = 'keenetic rci refused: ';
    const unsavedPrefix = 'keenetic config not saved: ';
    if (msg.startsWith(refusedPrefix)) {
      const detail = msg.slice(refusedPrefix.length).trim();
      return detail === 'router accepted the command but the device did not change'
        ? 'Роутер принял команду, но состояние устройства не изменилось.'
        : 'Роутер отклонил команду. ' + detail;
    }
    if (msg.startsWith(unsavedPrefix))
      return 'Политика изменена, но конфигурация роутера не сохранилась — после его '
        + 'перезагрузки вернётся прежняя. ' + msg.slice(unsavedPrefix.length).trim();
    return null;
  }

  function init(api) {
    api.mount('dialogs', DIALOG);
    api.open(openClients);
    api.action('clientsClose', () => api.$('clientsDlg').close());
    api.action('clientsReload', async () => {
      api.$('clientsMsg').textContent = '';
      await loadClients();
      lastClientsKey = '';
      renderClientList();
    });
    api.on('offline', renderClients);
    api.skipCloseOnTab(api.$('clientsTitle'), () => api.$('clientList').querySelector('[data-client]:not(:disabled)')
      || api.$('btnClientsReload'));
    api.$('clientsDlg').addEventListener('change', (e) => {
      if (e.target.matches('[data-client]')) clientToggle(e.target);
    });
  }

  // «5 устройств, 1 устройство, 2 устройства»: forms — [5, 1, 2]
  function plural(n, forms) {
    const n10 = n % 10, n100 = n % 100;
    const i = (n10 === 1 && n100 !== 11) ? 1
      : (n10 >= 2 && n10 <= 4 && (n100 < 12 || n100 > 14)) ? 2 : 0;
    return forms[i];
  }

  function clientsStateText(d) {
    if (!d) return '';
    if (!d.available) return 'XKeen не установлен — переключать устройства нельзя.';
    if (d.state === 'error') {
      return d.error === 'auth'
        ? 'API роутера требует токен доступа. Задайте NAIVEPANEL_KEENETIC_TOKEN в panel.conf и перезапустите панель. Токен создаётся в веб-интерфейсе Keenetic: «Управление» → «Пользователи и доступ» → «Токены доступа».'
        : 'API роутера не отвечает. Панель управляет устройствами через локальный API роутера (RCI): проверьте, что панель установлена на Keenetic, и нажмите «Обновить».';
    }
    if (d.state === 'no_policy')
      return 'В роутере нет политики доступа с именем «xkeen»: XKeen сейчас проксирует всех клиентов, переключать нечего.';
    return 'Отметьте устройства, которые должны ходить в интернет через XKeen. '
      + 'Переключение перезапускает соединения устройства.';
  }

  function clientByMac(mac) {
    return ((clientsData || {}).devices || []).find(x => x.mac === mac) || null;
  }

  // При включении незарегистрированного панель сначала регистрирует его в Keenetic
  function clientLocked() { return clientsBusy || NP.isOffline(); }

  // Состояние — текстом (не только цветом): акцент — в политике, нейтраль —
  // вне её, красный — доступа нет.
  function clientBadges(d) {
    const out = [];
    if (!d.registered) out.push(['не зарегистрировано', 'badge listen']);
    else if (!d.access) out.push(['без доступа', 'badge check fail']);
    if (d.in_xkeen) out.push(['через XKeen', 'badge']);
    else if (d.policy) out.push([d.policy_desc || d.policy, 'badge listen']);
    else out.push(['напрямую', 'badge listen']);
    if (d.schedule) out.push(['расписание', 'badge check busy']);
    return out.map(([text, cls]) => '<span class="' + cls + '">' + NP.esc(text) + '</span>').join('');
  }

  // Строка — label.chk: тап по всей строке переключает, □ не касается текста.
  function renderClientRow(d) {
    const name = NP.esc(d.name);
    const meta = NP.esc([d.ip, d.active ? 'онлайн' : 'офлайн'].filter(Boolean).join(' · '));
    return '<li><label class="chk client-row' + (d.active ? '' : ' offline') + '">'
      + '<span class="client-text"><span class="client-name" title="' + name + '">' + name + '</span>'
      + '<span class="client-meta">' + meta + '</span></span>'
      + '<span class="client-badges">' + clientBadges(d) + '</span>'
      + '<input type="checkbox" data-client="' + NP.esc(d.mac) + '"' + (d.in_xkeen ? ' checked' : '')
      + (clientLocked() ? ' disabled' : '')
      + ' aria-label="' + name + ' — через XKeen"'
      + (d.registered ? ''
        : ' title="Не зарегистрировано в Keenetic — при включении панель зарегистрирует устройство"')
      + '></label></li>';
  }

  function renderClientList() {
    const dlg = NP.$('clientsDlg');
    if (!dlg || !dlg.open) return;
    const d = clientsData || {};
    const ready = !!(d.available && d.state === 'ok');
    const warn = ready && !(d.core && d.core.running);
    // ядро не запущено — устройства политики идут напрямую: предупреждение отдельной
    // строкой, подсказка под ним остаётся нейтральной
    NP.$('clientsWarn').textContent = warn ? 'Ядро XKeen не запущено: устройства в политике идут напрямую, минуя прокси.' : '';
    NP.$('clientsWarn').hidden = !warn;
    NP.$('clientsState').textContent = clientsStateText(clientsData);
    NP.$('btnClientsReload').disabled = clientsBusy || NP.isOffline();
    const devices = ready ? (d.devices || []) : [];
    const key = JSON.stringify([ready, clientsBusy, NP.isOffline(), devices]);
    if (key === lastClientsKey) return;   // те же данные: не трогать DOM и фокус
    lastClientsKey = key;
    const list = NP.$('clientList');
    list.hidden = !ready;
    list.setAttribute('aria-busy', clientsBusy ? 'true' : 'false');
    list.innerHTML = '<li class="client-head" aria-hidden="true"><span>Устройство</span>'
      + '<span>через XKeen</span></li>'
      + (devices.map(renderClientRow).join('') || '<li class="empty">Устройства не найдены</li>');
  }

  function renderClients() {
    const dlg = NP.$('clientsDlg');
    if (dlg && dlg.open) renderClientList();
  }

  async function loadClients() {
    try { clientsData = await NP.jget(NP.url('')); }
    catch (e) { clientsData = null; }   // состояние неизвестно — диалог покажет пусто/ошибку
  }

  async function openClients() {
    if (clientsBusy || clientsOpening || NP.isOffline() || NP.$('clientsDlg').open) return;
    // Кнопку-триггер не выключаем на время загрузки: disabled снимает с неё
    // фокус, и закрытый диалог вернул бы его в body, а не на «Открыть».
    clientsOpening = true;
    try { await loadClients(); }
    finally { clientsOpening = false; }
    lastClientsKey = '';
    NP.$('clientsMsg').textContent = '';
    NP.$('clientsDlg').showModal();
    renderClientList();
    NP.$('clientsTitle').focus({preventScroll: true});
  }

  async function clientToggle(input) {
    const mac = input.dataset.client;
    const d = clientByMac(mac);
    const want = input.checked;
    if (!d || clientsBusy) { input.checked = !want; return; }
    const name = d.name || d.ip || mac;
    const unregistered = !d.registered;
    const what = want
      ? (unregistered
        ? 'Устройство «' + name + '» не зарегистрировано в Keenetic — панель зарегистрирует его и включит XKeen.'
        : 'Устройство «' + name + '» будет ходить в интернет через XKeen.')
      : 'Устройство «' + name + '» будет ходить в интернет напрямую, минуя XKeen.';
    const ok = await NP.askConfirm(
      what + '\nЕго текущие соединения будут перезапущены.',
      {ok: want ? 'Включить' : 'Выключить'});
    if (!ok) { input.checked = !want; return; }
    clientsBusy = true;
    NP.$('clientsMsg').textContent = '';
    renderClientList();
    let msg = '', okResult = true;
    try {
      await NP.jput(NP.url('/' + encodeURIComponent(mac)), {enabled: want});
      msg = 'Устройство «' + name + '» ' + (want
        ? (unregistered ? 'зарегистрировано в Keenetic и ходит через XKeen' : 'ходит через XKeen')
        : 'ходит напрямую');
    } catch (e) {
      msg = e.message;
      okResult = false;
    }
    clientsBusy = false;
    await loadClients();   // чекбоксы — по фактическому состоянию роутера
    lastClientsKey = '';
    if (NP.$('clientsDlg').open) renderClientList();
    // тосты под модальным диалогом затемнены — результат дублируем строкой в нём
    NP.$('clientsMsg').textContent = msg;
    NP.flash(msg, okResult);
    const again = NP.$('clientList').querySelector('[data-client="' + mac + '"]');
    if (again && !again.disabled) again.focus({preventScroll: true});
  }

  // Последней строкой: register() вызывает init() сразу, а state и разметка
  // выше (let/const) должны быть уже объявлены — иначе временная мёртвая зона.
  const NP = NaivePanel.ext({
    id: 'clients',
    title: 'Устройства и XKeen',
    errors: ERRORS,
    error: errorText,
    setup: init,
  });
})();
