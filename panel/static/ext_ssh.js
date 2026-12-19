// Расширение «ssh» (panel/ext_ssh.py): карточка «Роутер / SSH» в «Системе» —
// init-скрипт SSH-сервера роутера и его перезапуск. Скрипт расширения шаблон
// подключает после app.js, и всё нужное от ядра приходит через NaivePanel.ext()
// (docs/EXTENSIONS.md); имена закрыты в IIFE.
//
// Кнопка активна, только если расширение нашло init-скрипт. Действие штатное,
// но рвёт SSH-сессии — поэтому подтверждение. В отличие от ядра состояние
// читается своим запросом (GET /api/ext/ssh), а не из 3-секундного /api/status.

(function () {
  let sshData = null;    // последний GET /api/ext/ssh: найден ли init-скрипт
  let sshBusy = false;   // летит POST /api/ext/ssh/restart

  // Карточка — та же строка «статус + действие», что у разделов ядра.
  const CARD = '<h2 class="sect">Роутер / SSH</h2>'
    + '<div class="sect-row">'
    + '<div id="sshInfo">SSH: …</div>'
    + '<div class="actions"><button data-action="sshRestart" id="btnSshRestart" disabled'
    + ' title="Перезапустить SSH-сервер роутера">Перезапустить SSH</button></div>'
    + '</div>';

  // Технический ключ сервера → текст; 503 приходит с путём-подсказкой в описании.
  function errorText(msg) {
    if (typeof msg !== 'string') return '';
    if (msg.startsWith('SSH init script not found')) {
      return 'Init-скрипт SSH не найден — задайте путь в panel.conf (NAIVEPANEL_SSH_INIT).';
    }
    if (msg.startsWith('timeout running ')) {
      return 'SSH-сервер не ответил за 30 с — состояние неопределённое, проверьте доступ к роутеру.';
    }
    return '';
  }

  function renderSsh() {
    const info = NP.$('sshInfo'), btn = NP.$('btnSshRestart');
    const available = !!(sshData && sshData.available);
    const path = (sshData && sshData.init_script) || '';
    btn.disabled = !available || sshBusy || NP.isOffline();
    info.textContent = 'SSH: ' + (available ? (path.split('/').pop() || path) : 'init-скрипт не найден');
    info.title = available
      ? 'SSH-сервер роутера, init-скрипт: ' + path
      : (path
         ? 'init-скрипт не найден: ' + path + ' — проверьте NAIVEPANEL_SSH_INIT в panel.conf'
         : 'init-скрипт SSH не найден — задайте путь в panel.conf (NAIVEPANEL_SSH_INIT)');
    btn.title = available
      ? 'Перезапустить SSH-сервер роутера (' + path
        + '). Текущие SSH-сессии, включая туннель к панели, оборвутся'
      : info.title;
  }

  async function loadSsh() {
    try {
      sshData = await NP.jget(NP.url(''));
    } catch (e) {
      sshData = null;              // состояние неизвестно — кнопка выключена
    }
    renderSsh();
  }

  async function sshRestart() {
    if (sshBusy) return;
    if (!(await NP.askConfirm(
        'Перезапустить SSH-сервер роутера?\n'
        + 'Текущие SSH-сессии оборвутся. Если панель открыта через SSH-туннель, '
        + 'связь с ней пропадёт — туннель нужно будет поднять заново.',
        {ok: 'Перезапустить'}))) return;
    sshBusy = true;
    renderSsh();
    try {
      const d = await NP.jpost(NP.url('/restart'), null);
      const failed = typeof d.rc === 'number' && d.rc !== 0;
      NP.flash('SSH-сервер ' + (failed
        ? 'НЕ перезапустился: ' + (d.stderr || d.stdout || ('rc=' + d.rc))
        : 'перезапущен'), !failed);
    } catch (e) {
      // Через SSH-туннель ответ может не дойти: dropbear уже перезапущен, а
      // соединение оборвано — это не ошибка панели и не «нет связи» насовсем.
      if (!e.httpStatus) {
        NP.flash('Связь оборвалась — вероятно, SSH уже перезапускается. '
                 + 'Проверьте подключение к роутеру.', false, 12000);
      } else NP.flash(e.message, false);
    } finally {
      sshBusy = false;
      renderSsh();
    }
  }

  function init(api) {
    api.mount('system', CARD);
    api.action('sshRestart', sshRestart);
    api.on('refresh', loadSsh);        // при загрузке и после полного обновления данных
    api.on('offline', renderSsh);      // без связи кнопка выключена
  }

  const NP = NaivePanel.ext({id: 'ssh', title: 'SSH роутера', error: errorText, setup: init});
})();
