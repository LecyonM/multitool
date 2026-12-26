// Affichage « en direct » (ex. capture de paquets) : tableau qui se remplit tout seul, détail traduit
// en français, filtre, synthèse et export. L'interface interroge Rust toutes les ~250 ms : tant que
// l'écran n'est pas affiché, l'interrogation est suspendue (rien n'est perdu, le curseur reprend).
(() => {
  'use strict';

  const I18N = window.MultitoolI18n;
  const { t } = I18N;

  const tauri = window.__TAURI__;
  const invoke = tauri && tauri.core ? tauri.core.invoke : null;
  const POLL_MS = 250;
  const MAX_ROWS = 2000; // lignes gardées à l'écran (la mémoire de Rust en garde davantage)

  function h(tag, props, ...children) {
    const node = document.createElement(tag);
    for (const [key, value] of Object.entries(props || {})) {
      if (value === null || value === undefined || value === false) continue;
      if (key === 'class') node.className = value;
      else if (key === 'text') node.textContent = value;
      else if (key.startsWith('on')) node.addEventListener(key.slice(2), value);
      else node.setAttribute(key, value === true ? '' : value);
    }
    for (const child of children) if (child) node.append(child);
    return node;
  }

  /** Plus petit « chiffre rond » (1, 2, 5 × puissance de 10) qui contient `v` : sert de sommet à l'axe vertical. */
  function niceCeil(v) {
    const power = 10 ** Math.floor(Math.log10(v));
    for (const m of [1, 2, 5, 10]) if (v <= m * power) return m * power;
    return 10 * power;
  }

  /** Courbe d'une grandeur mesurée dans le temps (ex. latence d'une cible) : trait, mesures perdues en rouge, seuil en pointillés. */
  function renderChart(chart) {
    const NS = 'http://www.w3.org/2000/svg';
    const svg = (name, attrs, text) => {
      const node = document.createElementNS(NS, name);
      for (const [key, value] of Object.entries(attrs || {})) node.setAttribute(key, value);
      if (text !== undefined) node.textContent = text;
      return node;
    };
    const number = (v) => new Intl.NumberFormat(I18N.locale, { maximumFractionDigits: 2 }).format(v); // 2,5 en français, 2.5 en anglais
    const figure = h('figure', { class: 'live-chart' }, h('figcaption', { text: chart.title }));
    const count = chart.points.length;
    if (count === 0) {
      figure.append(h('p', { class: 'readout-idle', text: t('Pas encore de mesure.', 'No measurement yet.') }));
      return figure;
    }
    const W = 640;
    const H = 200;
    const left = 58;
    const right = 10;
    const top = 12;
    const bottom = 26;
    const values = chart.points.filter((v) => v !== null);
    // Sommet de l'axe : fixé par la session (ex. 100 pour un pourcentage), sinon un chiffre rond au-dessus de la plus grande valeur.
    const fixed = typeof chart.ceiling === 'number' && chart.ceiling > 0 ? chart.ceiling : null;
    const ceiling = fixed === null ? niceCeil(Math.max(1, ...values, chart.threshold || 0)) : Math.max(fixed, ...values);
    const x = (i) => left + (count <= 1 ? (W - left - right) / 2 : (i * (W - left - right)) / (count - 1));
    const y = (v) => top + (H - top - bottom) * (1 - v / ceiling);
    const root = svg('svg', { viewBox: `0 0 ${W} ${H}`, role: 'img', 'aria-label': chart.summary, class: 'chart-svg' });
    for (const v of [0, ceiling / 2, ceiling]) {
      root.append(svg('line', { x1: left, x2: W - right, y1: y(v), y2: y(v), class: 'chart-grid' }));
      root.append(svg('text', { x: left - 6, y: y(v) + 4, 'text-anchor': 'end', class: 'chart-text' }, `${number(v)} ${chart.unit}`));
    }
    chart.points.forEach((v, i) => {
      if (v === null) root.append(svg('line', { x1: x(i), x2: x(i), y1: top, y2: H - bottom, class: 'chart-loss' }));
    });
    if (chart.threshold !== null && chart.threshold !== undefined) {
      root.append(svg('line', { x1: left, x2: W - right, y1: y(chart.threshold), y2: y(chart.threshold), class: 'chart-threshold' }));
      root.append(svg('text', { x: W - right, y: y(chart.threshold) - 4, 'text-anchor': 'end', class: 'chart-text chart-text-alert' }, `${t('seuil', 'threshold')} ${number(chart.threshold)} ${chart.unit}`));
    }
    let path = '';
    let pen = false;
    chart.points.forEach((v, i) => {
      if (v === null) {
        pen = false;
        return;
      }
      path += `${pen ? 'L' : 'M'}${x(i).toFixed(1)} ${y(v).toFixed(1)} `;
      pen = true;
    });
    root.append(svg('path', { d: path.trim(), class: 'chart-line' }));
    if (count <= 120) {
      chart.points.forEach((v, i) => {
        if (v !== null) root.append(svg('circle', { cx: x(i), cy: y(v), r: 2.5, class: 'chart-dot' }));
      });
    }
    root.append(svg('text', { x: left, y: H - 6, class: 'chart-text' }, chart.since || t(`il y a ${count} mesure${count > 1 ? 's' : ''}`, `${count} measurement${count > 1 ? 's' : ''} ago`)));
    root.append(svg('text', { x: W - right, y: H - 6, 'text-anchor': 'end', class: 'chart-text' }, t('maintenant', 'now')));
    // La légende ne parle que de ce qui est dessiné : mesures perdues et seuil n'existent pas pour toutes les courbes.
    const legend = [t('Trait : valeur mesurée', 'Line: measured value')];
    if (chart.points.some((v) => v === null)) legend.push(t('barre rouge : mesure perdue', 'red bar: lost measurement'));
    if (chart.threshold !== null && chart.threshold !== undefined) legend.push(t('pointillés : seuil d’alerte', 'dotted lines: alert threshold'));
    figure.append(root, h('p', { class: 'live-chart-legend', text: legend.join(' · ') }));
    return figure;
  }

  const live = new Map(); // id d'utilitaire → vue en cours

  /** Crée la vue d'une session déjà démarrée côté Rust. */
  function create(utilityId, started, hooks) {
    const features = started.features || {};
    const view = {
      utilityId,
      session: started.session,
      columns: started.columns,
      cursor: 0,
      running: true,
      follow: true,
      filter: '',
      selected: null,
      timer: null,
      polling: false,
      attached: false,
      closed: false,
      shown: 0,
      detailKey: null,
    };

    const status = h('p', { class: 'live-status', role: 'status', text: t('Démarrage…', 'Starting…') });
    const alertList = h('ul', { class: 'live-alert-list' });
    const alertBox = h('section', { class: 'live-alerts', hidden: true, 'aria-label': t('Alertes', 'Alerts') }, h('h3', { text: t('Alertes', 'Alerts') }), alertList);
    const filterError = h('p', { class: 'live-filter-error', role: 'alert', hidden: true });
    const filterInput = h('input', {
      type: 'text',
      id: 'live-filter',
      class: 'live-filter',
      placeholder: features.filter_hint || '',
      spellcheck: 'false',
      autocomplete: 'off',
    });
    const stopButton = h('button', { type: 'button', class: 'btn btn-ghost', text: t('Arrêter', 'Stop') });
    const clearButton = h('button', { type: 'button', class: 'btn btn-ghost', text: t('Vider', 'Clear') });
    const followBox = h('input', { type: 'checkbox', id: 'live-follow', checked: true });
    const summaryButton = h('button', { type: 'button', class: 'btn btn-ghost', text: t('Synthèse', 'Summary') });
    // Deux exports de même extension (ex. tableau et SLA en .csv) se distinguent par leur libellé.
    const exportButtons = (features.exports || []).map((e) =>
      h('button', {
        type: 'button',
        class: 'btn btn-ghost',
        text: features.exports.filter((x) => x.extension === e.extension).length > 1 ? e.label : t(`Exporter .${e.extension}`, `Export .${e.extension}`),
      }),
    );
    // Plusieurs formats : un seul bouton « Exporter » et son menu, comme pour les résultats.
    let exportTools = exportButtons;
    if (exportButtons.length > 1) {
      const toggle = h('button', { type: 'button', class: 'btn btn-ghost has-caret', 'aria-haspopup': 'menu', 'aria-expanded': 'false', text: t('Exporter', 'Export') });
      const menu = h('div', { class: 'pop-menu', role: 'menu', 'aria-label': t('Exporter', 'Export'), hidden: true }, ...exportButtons);
      for (const button of exportButtons) {
        button.className = 'pop-item';
        button.setAttribute('role', 'menuitem');
      }
      window.MultitoolMenu.attach(toggle, menu);
      exportTools = [h('div', { class: 'menu-wrap' }, toggle, menu)];
    }
    const closeButton = h('button', { type: 'button', class: 'btn btn-ghost', text: t('Fermer la capture', 'Close the capture') });

    const head = h('tr', {}, ...view.columns.map((c) => h('th', { scope: 'col', text: c })));
    const body = h('tbody', {});
    const scroller = h(
      'div',
      { class: 'live-table', tabindex: '0', role: 'region', 'aria-label': t('Paquets capturés', 'Captured packets') },
      h('table', {}, h('thead', {}, head), body),
    );
    const detail = h('div', { class: 'live-detail', 'aria-live': 'off' });
    const summaryBox = h('div', { class: 'live-summary', hidden: true });
    const empty = h('p', { class: 'readout-idle live-empty', text: features.empty || t('En attente de données…', 'Waiting for data…') });

    const root = h(
      'div',
      { class: 'live' },
      features.filter_hint === null || features.filter_hint === undefined
        ? null
        : h('div', { class: 'live-bar' }, h('label', { for: 'live-filter', text: t('Filtre d’affichage', 'Display filter') }), filterInput),
      features.filter_hint === null || features.filter_hint === undefined ? null : filterError,
      h(
        'div',
        { class: 'live-tools' },
        stopButton,
        features.clear ? clearButton : null,
        features.follow ? h('label', { class: 'live-follow' }, followBox, h('span', { text: t('Suivre le direct', 'Follow the live feed') })) : null,
        features.summary ? summaryButton : null,
        ...exportTools,
        closeButton,
      ),
      status,
      alertBox,
      scroller,
      empty,
      detail,
      summaryBox,
    );
    view.root = root;

    const showFilterError = (message) => {
      filterError.hidden = !message;
      filterError.textContent = message || '';
      filterInput.setAttribute('aria-invalid', message ? 'true' : 'false');
    };

    function select(row) {
      if (features.detail === false) return;
      for (const r of body.querySelectorAll('tr[aria-selected="true"]')) {
        r.removeAttribute('aria-selected');
        r.tabIndex = -1;
      }
      row.setAttribute('aria-selected', 'true');
      row.tabIndex = 0;
      view.selected = Number(row.dataset.no);
      view.detailKey = null;
      showDetail(view.selected);
    }

    async function showDetail(no) {
      let info;
      try {
        info = await invoke('live_detail', { session: view.session, id: no });
      } catch (error) {
        detail.replaceChildren(h('p', { class: 'readout-idle', text: String(error) }));
        return;
      }
      if (view.selected !== no) return; // une autre ligne a été choisie entre-temps
      if (!info) {
        detail.replaceChildren(h('p', { class: 'readout-idle', text: t('Ce paquet n’est plus en mémoire (trop ancien).', 'This packet is no longer in memory (too old).') }));
        return;
      }
      // Un détail rafraîchi à chaque lecture (tableaux en bloc) n'est redessiné que s'il a changé.
      const key = JSON.stringify(info);
      if (key === view.detailKey) return;
      view.detailKey = key;
      // `replaceChildren` écrirait « null » à la place d'un bloc absent (pas de courbe, pas d'octets bruts) : on les écarte.
      const blocks = [
        h('h3', { class: 'live-detail-title', text: info.title }),
        h('p', { class: 'live-explain', text: info.explain }),
        info.chart ? renderChart(info.chart) : null,
        ...info.sections.map((s) =>
          h(
            'section',
            { class: 'live-section' },
            h('h4', { text: s.title }),
            h(
              'dl',
              { class: 'readout-table' },
              ...s.rows.map(([k, v]) =>
                h('div', { class: v.length > 60 || v.includes('\n') ? 'row is-long is-wide' : v.length > 24 || k.length + v.length > 40 ? 'row is-long' : 'row' }, h('dt', { text: k }), h('dd', { text: v })),
              ),
            ),
          ),
        ),
        info.hex ? h('details', { class: 'live-hex' }, h('summary', { text: t('Octets bruts (hexadécimal)', 'Raw bytes (hexadecimal)') }), h('pre', { class: 'readout-text', text: info.hex })) : null,
      ];
      detail.replaceChildren(...blocks.filter(Boolean));
    }

    /** Signale une alerte au système (fenêtre au second plan seulement : au premier plan, la liste suffit). */
    async function notify(text) {
      const notification = tauri && tauri.notification;
      if (!notification || document.hasFocus()) return;
      try {
        let allowed = await notification.isPermissionGranted();
        if (!allowed) allowed = (await notification.requestPermission()) === 'granted';
        if (allowed) notification.sendNotification({ title: 'Multitool', body: text.replace(/^[⚠✔]\s*/u, '') });
      } catch {
        /* pas de service de notifications sur cette machine : la liste à l'écran reste */
      }
    }

    function showAlerts(texts) {
      const time = new Date().toLocaleTimeString(I18N.locale);
      for (const text of texts) {
        alertList.prepend(h('li', { class: text.startsWith('✔') ? 'is-good' : 'is-bad', text: `${time}  ${text}` }));
        notify(text);
      }
      while (alertList.children.length > 50) alertList.lastElementChild.remove();
      alertBox.hidden = false;
      hooks.announce(texts.join(' '));
    }

    function addRows(rows) {
      const fragment = document.createDocumentFragment();
      for (const cells of rows) {
        const proto = (cells[4] || '').toLowerCase().replace(/[^a-z0-9]/g, '');
        const tr = h(
          'tr',
          { 'data-no': cells[0], class: `proto-${proto}`, tabindex: '-1' },
          ...cells.map((c, i) => h('td', { text: c, class: i === cells.length - 1 ? 'live-info' : null })),
        );
        fragment.append(tr);
      }
      body.append(fragment);
      view.shown = body.children.length;
      while (body.children.length > MAX_ROWS) body.firstElementChild.remove();
      empty.hidden = body.children.length > 0;
      if (view.follow && features.follow) scroller.scrollTop = scroller.scrollHeight;
    }

    /** Les colonnes ne font que s'élargir (jamais se rétrécir) : un chiffre de plus ne décale plus le reste. */
    const columnWidths = [];
    function lockColumnWidths() {
      const cells = [...head.children];
      cells.forEach((th, i) => {
        const width = Math.ceil(th.getBoundingClientRect().width);
        if (!columnWidths[i] || width > columnWidths[i]) columnWidths[i] = width;
        th.style.minWidth = `${columnWidths[i]}px`;
      });
    }

    async function poll() {
      if (view.polling || view.closed || !view.attached) return;
      view.polling = true;
      try {
        const result = await invoke('live_poll', { session: view.session, cursor: view.cursor, filter: view.filter });
        view.cursor = result.cursor;
        view.running = result.running;
        status.textContent = result.status;
        if (result.alerts && result.alerts.length) showAlerts(result.alerts);
        if (result.snapshot) {
          const keep = view.selected;
          scroller.classList.add('is-snapshot');
          body.replaceChildren();
          addRows(result.rows);
          lockColumnWidths();
          // Détail porteur de la courbe : la première ligne s'ouvre toute seule, tant qu'on n'a rien choisi.
          if (keep === null && features.select_first && body.firstElementChild) select(body.firstElementChild);
          if (keep !== null) {
            const again = body.querySelector(`tr[data-no="${keep}"]`);
            if (again) {
              again.setAttribute('aria-selected', 'true');
              again.tabIndex = 0;
              if (features.detail !== false) showDetail(keep); // le détail suit les mesures (courbe, compteurs)
            }
          }
        } else if (result.rows.length) addRows(result.rows);
        stopButton.disabled = !result.running;
        if (!result.running) stopTimer();
      } catch (error) {
        const message = String(error);
        // Un filtre invalide est une erreur de saisie, pas une panne de la capture.
        showFilterError(message);
        view.filter = '';
        stopTimer();
        startTimer();
      } finally {
        view.polling = false;
      }
    }

    function startTimer() {
      if (view.timer || view.closed) return;
      view.timer = window.setInterval(poll, POLL_MS);
    }
    function stopTimer() {
      window.clearInterval(view.timer);
      view.timer = null;
    }

    async function applyFilter() {
      const text = filterInput.value.trim();
      // Vérifie d'abord la syntaxe : un filtre faux ne vide pas l'écran.
      try {
        await invoke('live_poll', { session: view.session, cursor: Number.MAX_SAFE_INTEGER, filter: text });
      } catch (error) {
        showFilterError(String(error));
        return;
      }
      showFilterError('');
      view.filter = text;
      view.cursor = 0;
      view.selected = null;
      body.replaceChildren();
      empty.hidden = false;
      detail.replaceChildren();
      if (!view.timer && view.running) startTimer();
      await poll();
      if (!view.running) await poll();
    }

    filterInput.addEventListener('keydown', (event) => {
      if (event.key === 'Enter') {
        event.preventDefault();
        applyFilter();
      }
    });
    filterInput.addEventListener('change', applyFilter);

    body.addEventListener('click', (event) => {
      const row = event.target.closest('tr');
      if (row) select(row);
    });
    body.addEventListener('keydown', (event) => {
      const row = event.target.closest('tr');
      if (!row) return;
      let next = null;
      if (event.key === 'ArrowDown') next = row.nextElementSibling;
      else if (event.key === 'ArrowUp') next = row.previousElementSibling;
      else if (event.key === 'Home') next = body.firstElementChild;
      else if (event.key === 'End') next = body.lastElementChild;
      else if (event.key === 'Enter' || event.key === ' ') {
        event.preventDefault();
        select(row);
        return;
      }
      if (next) {
        event.preventDefault();
        next.focus();
        select(next);
      }
    });
    scroller.addEventListener('focus', () => {
      if (!body.querySelector('[aria-selected="true"]') && body.firstElementChild) body.firstElementChild.tabIndex = 0;
    });
    followBox.addEventListener('change', () => {
      view.follow = followBox.checked;
      if (view.follow) scroller.scrollTop = scroller.scrollHeight;
    });
    scroller.addEventListener('wheel', () => {
      // Remonter à la molette met le défilement automatique en pause, comme dans Wireshark.
      if (view.follow && scroller.scrollTop + scroller.clientHeight < scroller.scrollHeight - 40) {
        view.follow = false;
        followBox.checked = false;
      }
    });

    stopButton.addEventListener('click', async () => {
      await invoke('live_stop', { session: view.session });
      await poll();
      view.running = false;
      stopButton.disabled = true;
      stopTimer();
      hooks.announce(t('Capture arrêtée. Les paquets restent consultables.', 'Capture stopped. The packets remain available.'));
    });
    clearButton.addEventListener('click', async () => {
      await invoke('live_clear', { session: view.session });
      view.cursor = 0;
      view.selected = null;
      view.detailKey = null;
      body.replaceChildren();
      empty.hidden = false;
      detail.replaceChildren();
      summaryBox.hidden = true;
      alertList.replaceChildren();
      alertBox.hidden = true;
      await poll();
    });
    summaryButton.addEventListener('click', async () => {
      if (!summaryBox.hidden) {
        summaryBox.hidden = true;
        summaryButton.textContent = t('Synthèse', 'Summary');
        return;
      }
      try {
        const output = await invoke('live_summary', { session: view.session, filter: view.filter });
        summaryBox.replaceChildren(hooks.renderOutput(output));
        summaryBox.hidden = false;
        summaryButton.textContent = t('Masquer la synthèse', 'Hide the summary');
        summaryBox.scrollIntoView({ block: 'nearest' });
      } catch (error) {
        hooks.announce(String(error));
      }
    });

    async function exportAs(format, label, extension) {
      const dialog = tauri && tauri.dialog;
      if (!dialog || !dialog.save) return;
      const stamp = new Date().toISOString().slice(0, 19).replace(/[:T]/g, '-');
      const path = await dialog.save({
        title: label,
        defaultPath: `${format === extension ? 'capture' : format}-${stamp}.${extension}`,
        filters: [{ name: label, extensions: [extension] }],
      });
      if (!path) return;
      try {
        const saved = await invoke('live_export', { session: view.session, format, filter: view.filter, path });
        status.textContent = t(`Enregistré : ${saved}`, `Saved: ${saved}`);
        hooks.announce(t(`Fichier enregistré : ${saved}`, `File saved: ${saved}`));
      } catch (error) {
        status.textContent = String(error);
        hooks.announce(String(error));
      }
    }
    (features.exports || []).forEach((e, i) =>
      exportButtons[i].addEventListener('click', () => exportAs(e.format, e.label, e.extension)),
    );
    closeButton.addEventListener('click', () => hooks.close(utilityId));

    view.attach = (container) => {
      container.replaceChildren(root);
      view.attached = true;
      if (view.running) startTimer();
      poll();
    };
    view.detach = () => {
      view.attached = false;
      stopTimer();
    };
    view.dispose = async () => {
      view.closed = true;
      stopTimer();
      try {
        await invoke('live_close', { session: view.session });
      } catch {
        /* déjà fermée */
      }
    };
    live.set(utilityId, view);
    return view;
  }

  window.MultitoolLive = {
    create,
    get: (id) => live.get(id),
    forget: (id) => live.delete(id),
  };
})();
