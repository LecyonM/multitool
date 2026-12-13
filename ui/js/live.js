// Affichage « en direct » (ex. capture de paquets) : tableau qui se remplit tout seul, détail traduit
// en français, filtre, synthèse et export. L'interface interroge Rust toutes les ~250 ms : tant que
// l'écran n'est pas affiché, l'interrogation est suspendue (rien n'est perdu, le curseur reprend).
(() => {
  'use strict';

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
    };

    const status = h('p', { class: 'live-status', role: 'status', text: 'Démarrage…' });
    const filterError = h('p', { class: 'live-filter-error', role: 'alert', hidden: true });
    const filterInput = h('input', {
      type: 'text',
      id: 'live-filter',
      class: 'live-filter',
      placeholder: features.filter_hint || '',
      spellcheck: 'false',
      autocomplete: 'off',
    });
    const stopButton = h('button', { type: 'button', class: 'btn btn-ghost', text: 'Arrêter' });
    const clearButton = h('button', { type: 'button', class: 'btn btn-ghost', text: 'Vider' });
    const followBox = h('input', { type: 'checkbox', id: 'live-follow', checked: true });
    const summaryButton = h('button', { type: 'button', class: 'btn btn-ghost', text: 'Synthèse' });
    const exportButtons = (features.exports || []).map((e) =>
      h('button', { type: 'button', class: 'btn btn-ghost', text: `Exporter .${e.extension}` }),
    );
    const closeButton = h('button', { type: 'button', class: 'btn btn-ghost', text: 'Fermer la capture' });

    const head = h('tr', {}, ...view.columns.map((c) => h('th', { scope: 'col', text: c })));
    const body = h('tbody', {});
    const scroller = h(
      'div',
      { class: 'live-table', tabindex: '0', role: 'region', 'aria-label': 'Paquets capturés' },
      h('table', {}, h('thead', {}, head), body),
    );
    const detail = h('div', { class: 'live-detail', 'aria-live': 'off' });
    const summaryBox = h('div', { class: 'live-summary', hidden: true });
    const empty = h('p', { class: 'readout-idle live-empty', text: features.empty || 'En attente de données…' });

    const root = h(
      'div',
      { class: 'live' },
      features.filter_hint === null || features.filter_hint === undefined
        ? null
        : h('div', { class: 'live-bar' }, h('label', { for: 'live-filter', text: 'Filtre d’affichage' }), filterInput),
      features.filter_hint === null || features.filter_hint === undefined ? null : filterError,
      h(
        'div',
        { class: 'live-tools' },
        stopButton,
        features.clear ? clearButton : null,
        features.follow ? h('label', { class: 'live-follow' }, followBox, h('span', { text: 'Suivre le direct' })) : null,
        features.summary ? summaryButton : null,
        ...exportButtons,
        closeButton,
      ),
      status,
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
        detail.replaceChildren(h('p', { class: 'readout-idle', text: 'Ce paquet n’est plus en mémoire (trop ancien).' }));
        return;
      }
      detail.replaceChildren(
        h('h3', { class: 'live-detail-title', text: info.title }),
        h('p', { class: 'live-explain', text: info.explain }),
        ...info.sections.map((s) =>
          h(
            'section',
            { class: 'live-section' },
            h('h4', { text: s.title }),
            h(
              'dl',
              { class: 'readout-table' },
              ...s.rows.map(([k, v]) =>
                h('div', { class: v.length > 14 ? 'row is-long' : 'row' }, h('dt', { text: k }), h('dd', { text: v })),
              ),
            ),
          ),
        ),
        h('details', { class: 'live-hex' }, h('summary', { text: 'Octets bruts (hexadécimal)' }), h('pre', { class: 'readout-text', text: info.hex })),
      );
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
        if (result.snapshot) {
          const keep = view.selected;
          scroller.classList.add('is-snapshot');
          body.replaceChildren();
          addRows(result.rows);
          lockColumnWidths();
          if (keep !== null) {
            const again = body.querySelector(`tr[data-no="${keep}"]`);
            if (again) {
              again.setAttribute('aria-selected', 'true');
              again.tabIndex = 0;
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
      hooks.announce('Capture arrêtée. Les paquets restent consultables.');
    });
    clearButton.addEventListener('click', async () => {
      await invoke('live_clear', { session: view.session });
      view.cursor = 0;
      view.selected = null;
      body.replaceChildren();
      empty.hidden = false;
      detail.replaceChildren();
      summaryBox.hidden = true;
      await poll();
    });
    summaryButton.addEventListener('click', async () => {
      if (!summaryBox.hidden) {
        summaryBox.hidden = true;
        summaryButton.textContent = 'Synthèse';
        return;
      }
      try {
        const output = await invoke('live_summary', { session: view.session, filter: view.filter });
        summaryBox.replaceChildren(hooks.renderOutput(output));
        summaryBox.hidden = false;
        summaryButton.textContent = 'Masquer la synthèse';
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
        defaultPath: `capture-${stamp}.${extension}`,
        filters: [{ name: label, extensions: [extension] }],
      });
      if (!path) return;
      try {
        const saved = await invoke('live_export', { session: view.session, format, filter: view.filter, path });
        status.textContent = `Enregistré : ${saved}`;
        hooks.announce(`Fichier enregistré : ${saved}`);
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
