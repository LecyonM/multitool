/* Tableau de bord : état de la machine en direct, alertes, derniers résultats, raccourcis.
   Le module ne connaît ni les formulaires ni les sessions : app.js lui fournit des fonctions (voir `configure`). */
(function () {
  'use strict';

  const POLL_MS = 2000;
  const HISTORY = 60; // points conservés pour la courbe du processeur
  const DISK_WARN = 90; // % utilisé : « presque plein »
  const DISK_CRIT = 97;
  const RAM_WARN = 90;
  const CPU_WARN = 90;
  const UPTIME_WARN_DAYS = 30;

  const grid = document.getElementById('dash-grid');
  const subtitle = document.getElementById('dash-subtitle');
  const liveText = document.getElementById('dash-live-text');
  const liveBox = document.getElementById('dash-live');

  let api = { invoke: null, utilities: () => [], results: () => [], open: () => {}, update: () => null };
  let timer = null;
  let visible = false;
  let status = null;
  const cpuHistory = [];
  let failures = 0;

  function h(tag, props, ...children) {
    const node = document.createElement(tag);
    for (const [key, value] of Object.entries(props || {})) {
      if (value === null || value === undefined || value === false) continue;
      if (key === 'text') node.textContent = value;
      else if (key === 'class') node.className = value;
      else if (key.startsWith('on')) node.addEventListener(key.slice(2), value);
      else node.setAttribute(key, value === true ? '' : value);
    }
    for (const child of children.flat()) {
      if (child === null || child === undefined || child === false) continue;
      node.append(child);
    }
    return node;
  }

  const svg = (tag, attrs) => {
    const node = document.createElementNS('http://www.w3.org/2000/svg', tag);
    for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, v);
    return node;
  };

  /* ---------- Formats ---------- */

  function bytes(value) {
    const units = ['o', 'Ko', 'Mo', 'Go', 'To'];
    let v = value;
    let i = 0;
    while (v >= 1024 && i < units.length - 1) {
      v /= 1024;
      i += 1;
    }
    const text = i === 0 || v >= 100 ? Math.round(v).toString() : v.toFixed(1).replace('.', ',');
    return `${text} ${units[i]}`;
  }

  const rate = (value) => `${bytes(value)}/s`;

  function duration(seconds) {
    const d = Math.floor(seconds / 86400);
    const hh = Math.floor((seconds % 86400) / 3600);
    const m = Math.floor((seconds % 3600) / 60);
    if (d) return `${d} j ${hh} h`;
    if (hh) return `${hh} h ${String(m).padStart(2, '0')} min`;
    return `${m} min`;
  }

  const pct = (part, total) => (total ? Math.round((part / total) * 100) : 0);

  function ago(date) {
    const s = Math.max(0, Math.round((Date.now() - date.getTime()) / 1000));
    if (s < 60) return "à l'instant";
    if (s < 3600) return `il y a ${Math.floor(s / 60)} min`;
    if (s < 86400) return `il y a ${Math.floor(s / 3600)} h`;
    return `il y a ${Math.floor(s / 86400)} j`;
  }

  /* ---------- Éléments visuels ---------- */

  /** Jauge à segments : l'état s'affiche aussi en toutes lettres, jamais par la seule couleur. */
  function meter(percent, level, label) {
    return h(
      'div',
      {
        class: `meter${level ? ` is-${level}` : ''}`,
        role: 'meter',
        'aria-valuemin': '0',
        'aria-valuemax': '100',
        'aria-valuenow': String(percent),
        'aria-label': label,
      },
      h('span', { class: 'meter-fill', style: `width:${Math.min(100, Math.max(0, percent))}%` }),
    );
  }

  function sparkline(values) {
    const w = 120;
    const hgt = 34;
    const root = svg('svg', { viewBox: `0 0 ${w} ${hgt}`, class: 'spark', 'aria-hidden': 'true', preserveAspectRatio: 'none' });
    if (values.length < 2) return root;
    const step = w / (HISTORY - 1);
    const offset = w - step * (values.length - 1);
    const points = values.map((v, i) => `${(offset + i * step).toFixed(1)},${(hgt - 2 - (Math.min(100, v) / 100) * (hgt - 4)).toFixed(1)}`);
    root.append(svg('polyline', { points: points.join(' '), class: 'spark-line', fill: 'none' }));
    return root;
  }

  function tile(title, className, ...children) {
    const headingId = `tile-${title.toLowerCase().replace(/[^a-z]+/g, '-')}`;
    return h('section', { class: `tile ${className || ''}`.trim(), 'aria-labelledby': headingId }, h('h2', { class: 'tile-title', id: headingId, text: title }), ...children);
  }

  function metric(value, unit) {
    return h('p', { class: 'metric' }, h('span', { class: 'metric-value', text: value }), unit ? h('span', { class: 'metric-unit', text: unit }) : null);
  }

  /* ---------- Alertes ---------- */

  const SEVERITY = { critical: 0, warning: 1, info: 2 };

  /** Alertes calculées : état de la machine, mise à jour disponible, derniers résultats d'outils. */
  function computeAlerts() {
    const alerts = [];
    if (status) {
      for (const disk of status.disks) {
        const used = pct(disk.total - disk.free, disk.total);
        if (used >= DISK_WARN) {
          alerts.push({
            level: used >= DISK_CRIT ? 'critical' : 'warning',
            title: `Disque ${disk.mount || disk.name} presque plein (${used} % utilisé)`,
            detail: `Il reste ${bytes(disk.free)}. L'analyseur d'espace disque montre ce qui occupe la place.`,
            tool: 'disk_usage',
          });
        }
      }
      const ram = pct(status.memory_used, status.memory_total);
      if (ram >= RAM_WARN) {
        alerts.push({ level: 'warning', title: `Mémoire très sollicitée (${ram} %)`, detail: 'Fermez des programmes ou consultez le gestionnaire de démarrage.', tool: 'startup_manager' });
      }
      if (cpuHistory.length >= 5 && cpuHistory.slice(-5).every((v) => v >= CPU_WARN)) {
        alerts.push({ level: 'warning', title: 'Processeur saturé depuis plusieurs secondes', detail: `Utilisation : ${Math.round(cpuHistory[cpuHistory.length - 1])} %.` });
      }
      const days = status.uptime_seconds / 86400;
      if (days >= UPTIME_WARN_DAYS) {
        alerts.push({ level: 'info', title: `Machine allumée depuis ${Math.floor(days)} jours`, detail: 'Un redémarrage applique les mises à jour en attente.' });
      }
    }
    const update = api.update();
    if (update) {
      alerts.push({ level: 'info', title: `Multitool ${update.version} est disponible`, detail: `Vous utilisez la version ${update.current}. Le bandeau en bas à droite permet de l'installer.` });
    }
    for (const entry of api.results()) {
      // Un relevé d'un lancement précédent compte encore une semaine ; sa date est rappelée dans l'alerte.
      if (entry.restored && Date.now() - entry.at.getTime() > 7 * 86400000) continue;
      const found = judge(entry);
      if (found) alerts.push({ ...found, detail: `${entry.restored ? `Relevé ${ago(entry.at)}. ` : ''}${found.detail}`, tool: entry.id, when: entry.at });
    }
    return alerts.sort((a, b) => SEVERITY[a.level] - SEVERITY[b.level]);
  }

  const rowOf = (output, label) => (output.table || []).find((row) => row.label.startsWith(label));

  /** Lit le résultat de certains outils pour en tirer un niveau ; null si tout va bien ou si l'outil n'a pas de verdict. */
  function judge(entry) {
    const out = entry.output;
    if (entry.id === 'security_audit') {
      const serious = Number((rowOf(out, 'Points graves') || {}).value);
      if (serious > 0) return { level: 'critical', title: `Audit de sécurité : ${serious} point(s) grave(s)`, detail: 'Ouvrez le résultat : chaque point explique comment le corriger.' };
    } else if (entry.id === 'tls_cert') {
      const trust = rowOf(out, 'Confiance');
      if (trust && trust.value.startsWith('NON DE CONFIANCE')) return { level: 'warning', title: 'Certificat TLS non fiable', detail: trust.value };
    } else if (entry.id === 'file_scanner') {
      const verdict = rowOf(out, 'Verdict');
      if (verdict && !verdict.value.startsWith('Aucun signe')) return { level: 'critical', title: 'Fichier analysé jugé suspect', detail: verdict.value };
    }
    return null;
  }

  /** Une ligne de synthèse pour un résultat quelconque. */
  function summarize(output) {
    if (output.table && output.table.length) {
      const [first, second] = output.table;
      return [first, second].filter(Boolean).map((r) => `${r.label} : ${r.value}`).join(' · ');
    }
    if (output.grid && output.grid.rows.length) return `${output.grid.rows.length} ligne(s)`;
    if (output.selection && output.selection.rows.length) return `${output.selection.rows.length} élément(s)`;
    if (output.text) return output.text.split('\n').find((l) => l.trim()) || '';
    return 'Terminé';
  }

  /* ---------- Rendu ---------- */

  const LEVEL_LABEL = { critical: 'Critique', warning: 'À surveiller', info: 'Information' };

  function toolLink(id, text) {
    const utility = api.utilities().find((u) => u.id === id);
    if (!utility) return null;
    return h('button', { type: 'button', class: 'tile-link', onclick: () => api.open(id), text: text || utility.name });
  }

  function renderStatusTiles() {
    const s = status;
    if (!s) {
      return [h('section', { class: 'tile tile-wide' }, h('p', { class: 'tile-empty', text: "L'état de la machine n'est pas disponible dans cet aperçu." }))];
    }
    const cpu = Math.round(s.cpu_percent);
    const ram = pct(s.memory_used, s.memory_total);
    const tiles = [];

    tiles.push(
      tile('Processeur', 'tile-metric', metric(String(cpu), '%'), meter(cpu, cpu >= CPU_WARN ? 'warn' : '', 'Utilisation du processeur'), sparkline(cpuHistory), h('p', { class: 'tile-note', text: `${s.cpu_count} cœurs logiques` })),
    );
    tiles.push(
      tile('Mémoire', 'tile-metric', metric(String(ram), '%'), meter(ram, ram >= RAM_WARN ? 'warn' : '', 'Mémoire utilisée'), h('p', { class: 'tile-note', text: `${bytes(s.memory_used)} sur ${bytes(s.memory_total)}` })),
    );
    tiles.push(
      tile(
        'Réseau',
        'tile-metric',
        h('p', { class: 'rates' }, h('span', { class: 'rate-label', text: 'Reçu' }), h('span', { class: 'rate-value', text: rate(s.net_down) })),
        h('p', { class: 'rates' }, h('span', { class: 'rate-label', text: 'Émis' }), h('span', { class: 'rate-value', text: rate(s.net_up) })),
        h('p', { class: 'tile-note' }, toolLink('connection_info', 'Détail de ma connexion')),
      ),
    );
    tiles.push(tile('Activité', 'tile-metric', metric(duration(s.uptime_seconds), ''), h('p', { class: 'tile-note', text: 'depuis le dernier démarrage' })));
    return tiles;
  }

  function renderDisks() {
    const disks = status ? status.disks : [];
    const rows = disks.map((disk) => {
      const used = pct(disk.total - disk.free, disk.total);
      const level = used >= DISK_CRIT ? 'crit' : used >= DISK_WARN ? 'warn' : '';
      return h(
        'li',
        { class: 'disk' },
        h('div', { class: 'disk-head' }, h('span', { class: 'disk-name', text: disk.mount || disk.name }), h('span', { class: 'disk-free', text: `${bytes(disk.free)} libres sur ${bytes(disk.total)}` })),
        meter(used, level, `Espace utilisé sur ${disk.mount || disk.name}`),
        h('p', { class: 'disk-note' }, `${used} % utilisé`, level ? h('strong', { class: 'flag', text: level === 'crit' ? ' · presque plein' : ' · à surveiller' }) : null),
      );
    });
    return tile(
      'Disques',
      'tile-wide',
      rows.length ? h('ul', { class: 'disk-list', role: 'list' }, ...rows) : h('p', { class: 'tile-empty', text: 'Aucun disque détecté.' }),
      h('p', { class: 'tile-note' }, toolLink('disk_usage', "Voir ce qui occupe la place"), ' ', toolLink('temp_cleaner', 'Nettoyer les fichiers temporaires')),
    );
  }

  function renderAlerts() {
    const alerts = computeAlerts();
    const body = alerts.length
      ? h(
          'ul',
          { class: 'alert-list', role: 'list' },
          ...alerts.map((a) =>
            h(
              'li',
              { class: `alert is-${a.level}` },
              h('span', { class: 'alert-badge', text: LEVEL_LABEL[a.level] }),
              h('div', { class: 'alert-body' }, h('p', { class: 'alert-title', text: a.title }), h('p', { class: 'alert-detail', text: a.detail }), a.tool ? toolLink(a.tool, 'Ouvrir l’outil') : null),
            ),
          ),
        )
      : h('p', { class: 'tile-empty', text: 'Rien à signaler : disques, mémoire et résultats récents sont normaux.' });
    return tile('Alertes', 'tile-alerts', body);
  }

  function renderResults() {
    const entries = api.results();
    let body;
    if (entries.length) {
      body = h(
        'ul',
        { class: 'result-list', role: 'list' },
        ...entries.slice(0, 6).map((e) =>
          h(
            'li',
            {},
            h('button', { type: 'button', class: 'result-item', onclick: () => api.open(e.id) }, h('span', { class: 'result-name', text: e.name }), h('span', { class: 'result-when', text: ago(e.at) }), h('span', { class: 'result-sum', text: summarize(e.output) })),
          ),
        ),
      );
    } else {
      body = h('div', { class: 'tile-empty' }, h('p', { text: "Aucun outil lancé pour l'instant. Commencez par connaître votre connexion : ses informations servent aux autres outils." }), toolLink('connection_info', 'Informations sur ma connexion'));
    }
    return tile('Derniers résultats', 'tile-results', body);
  }

  function renderShortcuts() {
    const first = new Map();
    for (const u of api.utilities()) if (!first.has(u.category)) first.set(u.category, u);
    return tile(
      'Raccourcis',
      'tile-shortcuts',
      h('ul', { class: 'shortcut-list', role: 'list' }, ...[...first.values()].map((u) => h('li', {}, h('button', { type: 'button', class: 'shortcut', onclick: () => api.open(u.id) }, h('span', { class: 'shortcut-name', text: u.name }), h('span', { class: 'shortcut-cat', text: u.category, lang: 'fr' }))))),
    );
  }

  function render() {
    // Remplacement en bloc : pas de décalage, et le focus est conservé sur le même bouton.
    const focusedKey = document.activeElement && grid.contains(document.activeElement) ? document.activeElement.textContent : null;
    grid.replaceChildren(...renderStatusTiles(), renderAlerts(), renderResults(), renderDisks(), renderShortcuts());
    if (focusedKey) {
      const again = [...grid.querySelectorAll('button')].find((b) => b.textContent === focusedKey);
      if (again) again.focus();
    }
    if (status) {
      subtitle.textContent = `${status.host || 'Cette machine'} · ${status.os}`.trim();
    }
  }

  /* ---------- Relevés ---------- */

  async function poll() {
    if (!api.invoke) return;
    try {
      status = await api.invoke('machine_status');
      failures = 0;
      cpuHistory.push(status.cpu_percent);
      if (cpuHistory.length > HISTORY) cpuHistory.shift();
      liveText.textContent = 'En direct';
      liveBox.classList.remove('is-stale');
    } catch {
      failures += 1;
      if (failures >= 2) {
        liveText.textContent = 'Relevé interrompu';
        liveBox.classList.add('is-stale');
      }
    }
    if (visible) render();
  }

  function schedule() {
    clearTimeout(timer);
    if (visible && !document.hidden) timer = setTimeout(async () => {
      await poll();
      schedule();
    }, POLL_MS);
  }

  /* ---------- API ---------- */

  window.MultitoolDashboard = {
    configure(options) {
      api = { ...api, ...options };
    },
    show() {
      visible = true;
      render();
      poll().then(schedule);
    },
    hide() {
      visible = false;
      clearTimeout(timer);
    },
    /** Redessine tout de suite (nouveau résultat, mise à jour détectée…). */
    refresh() {
      if (visible) render();
    },
  };

  document.addEventListener('visibilitychange', () => {
    if (!document.hidden && visible) poll().then(schedule);
  });
})();
