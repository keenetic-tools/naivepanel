// Расширение «ssh» (panel/ext_ssh.py): собственный диалог «SSH роутера» из
// раздела «Расширения» — init-скрипт SSH-сервера роутера и его перезапуск.
// Скрипт расширения шаблон подключает после app.js, и всё нужное от ядра
// приходит через NaivePanel.ext() (docs/EXTENSIONS.md); имена закрыты в IIFE.
//
// Кнопка активна, только если расширение нашло init-скрипт. Действие штатное,
// но рвёт SSH-сессии — поэтому подтверждение. Состояние читается своим запросом
// (GET /api/ext/ssh) при открытии диалога и по «Обновить», а не из /api/status.

(function () {
  let sshData = null;    // последний GET /api/ext/ssh: найден ли init-скрипт
  let sshBusy = false;   // летит POST /api/ext/ssh/restart

  // Диалог — тот же каркас, что у диалогов ядра (.edlg-*), без формы:
  // состояние и две кнопки действия.
  const CLOSE = '<svg class="ic" viewBox="0 0 16 16" fill="none" stroke="currentColor"'
    + ' stroke-width="2" stroke-linecap="round" aria-hidden="true">'
    + '<path d="M4 4l8 8M12 4l-8 8"/></svg>';
  const DIALOG = '<dialog id="sshDlg" aria-labelledby="sshTitle" aria-describedby="sshInfo">'
    + '<div class="edlg-head">'
    + '<h2 id="sshTitle" tabindex="-1">SSH роутера</h2>'
    + '<button type="button" class="close" id="btnSshClose" data-action="sshClose"'
    + ' aria-label="Закрыть" title="Закрыть (Esc)">' + CLOSE + '</button>'
    + '</div>'
    + '<div class="edlg-body">'
    + '<p id="sshInfo" class="hint" role="status">SSH: …</p>'
    + '</div>'
    + '<div class="edlg-foot">'
    + '<div class="dlg-actions">'
    + '<button type="button" class="ghost" data-action="sshReload" id="sshReload"'
    + ' title="Перечитать статус SSH-сервера">Обновить</button>'
    + '<button type="button" class="ghost" data-action="sshRestart" id="btnSshRestart" disabled'
    + ' title="Перезапустить SSH-сервер роутера">Перезапустить SSH</button>'
    + '</div></div></dialog>';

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
    const info = NP.$('sshInfo'), btn = NP.$('btnSshRestart'), reload = NP.$('sshReload');
    const available = !!(sshData && sshData.available);
    const path = (sshData && sshData.init_script) || '';
    btn.disabled = !available || sshBusy || NP.isOffline();
    reload.disabled = sshBusy || NP.isOffline();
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

  async function openSsh() {
    if (sshBusy || NP.isOffline() || NP.$('sshDlg').open) return;
    await loadSsh();
    NP.$('sshDlg').showModal();
    renderSsh();
    NP.$('sshTitle').focus({preventScroll: true});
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
    api.mount('dialogs', DIALOG);
    api.open(openSsh);
    api.action('sshClose', () => api.$('sshDlg').close());
    api.action('sshReload', loadSsh);
    api.action('sshRestart', sshRestart);
    api.on('offline', renderSsh);      // без связи кнопки выключены
    api.skipCloseOnTab(api.$('sshTitle'), () => api.$('btnSshRestart'));
  }

  const NP = NaivePanel.ext({id: 'ssh', title: 'SSH роутера', error: errorText,
    setup: init,
  });
})();
