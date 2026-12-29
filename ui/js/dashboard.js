/* Tableau de bord : état de la machine en direct, alertes, derniers résultats, raccourcis.
   Le module ne connaît ni les formulaires ni les sessions : app.js lui fournit des fonctions (voir `configure`). */
(function () {
  'use strict';

  const I18N = window.MultitoolI18n;
  const { t } = I18N;

  const POLL_MS = 2000;
  const HISTORY = 60; // points conservés pour la courbe du processeur
  const DISK_WARN = 90; // % utilisé : « presque plein »
  const DISK_CRIT = 97;
  const RAM_WARN = 90;
  const CPU_WARN = 90;
  const UPTIME_WARN_DAYS = 30;

  const home = document.getElementById('empty-state');
  const grid = document.getElementById('dash-grid');
  const launch = document.getElementById('dash-launch');
  const onboarding = document.getElementById('onboarding');
  const editor = document.getElementById('dash-editor');
  const customizeButton = document.getElementById('dash-customize');
  const subtitle = document.getElementById('dash-subtitle');
  const liveText = document.getElementById('dash-live-text');
  const liveBox = document.getElementById('dash-live');

  let api = { invoke: null, utilities: () => [], results: () => [], open: () => {}, update: () => null };
  let timer = null;
  let visible = false;
  let status = null;
  let pendingDeal = false;
  let onboardingBuilt = false;
  const cpuHistory = [];
  let failures = 0;

  /* ---------- Disposition choisie par l'utilisateur ---------- */

  const LAYOUT_KEY = 'multitool.dashboard.layout';
  /** Les tuiles que l'on peut afficher, masquer et ranger, dans l'ordre d'origine. */
  const TILES = [
    { id: 'cpu', label: t('Processeur', 'Processor'), needsStatus: true },
    { id: 'memory', label: t('Mémoire', 'Memory'), needsStatus: true },
    { id: 'network', label: t('Réseau', 'Network'), needsStatus: true },
    { id: 'uptime', label: t('Activité', 'Activity'), needsStatus: true },
    { id: 'alerts', label: t('Alertes', 'Alerts') },
    { id: 'results', label: t('Derniers résultats', 'Latest results') },
    { id: 'disks', label: t('Disques', 'Disks'), needsStatus: true },
    { id: 'shortcuts', label: t('Raccourcis', 'Shortcuts') },
  ];
  const KNOWN = TILES.map((t) => t.id);

  const defaultLayout = () => ({ order: [...KNOWN], hidden: [] });

  /** Ramène une disposition lue du disque à des valeurs sûres : tuiles inconnues retirées, nouvelles tuiles ajoutées à la fin. */
  function sanitizeLayout(raw) {
    const order = [];
    const hidden = [];
    if (raw && Array.isArray(raw.order)) {
      for (const id of raw.order) if (KNOWN.includes(id) && !order.includes(id)) order.push(id);
    }
    for (const id of KNOWN) if (!order.includes(id)) order.push(id);
    if (raw && Array.isArray(raw.hidden)) {
      for (const id of raw.hidden) if (KNOWN.includes(id) && !hidden.includes(id)) hidden.push(id);
    }
    return { order, hidden };
  }

  function loadLayout() {
    try {
      const text = window.localStorage.getItem(LAYOUT_KEY);
      return sanitizeLayout(text ? JSON.parse(text) : null);
    } catch {
      return defaultLayout();
    }
  }

  function saveLayout() {
    try {
      window.localStorage.setItem(LAYOUT_KEY, JSON.stringify(layout));
    } catch {
      /* stockage indisponible : le choix vaut pour cette session seulement */
    }
  }

  let layout = loadLayout();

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

  /* ---------- Point d'entrée unique : une intention, pas 63 outils ---------- */

  const USAGE_KEY = 'multitool.usage';
  const ONBOARD_KEY = 'multitool.onboarding.done';
  const GOALS = [
    {
      id: 'connection',
      title: t('Comprendre ma machine et mon réseau', 'Understand my machine and network'),
      note: t('Connexion, adresse IP, appareils connectés, disques', 'Connection, IP address, connected devices, disks'),
      tools: ['connection_info', 'network_scanner', 'disk_usage'],
      first: 'connection_info',
    },
    {
      id: 'fix',
      title: t('Résoudre un problème', 'Fix a problem'),
      note: t('Test de latence, ports ouverts, audit, processus', 'Latency, open ports, security audit, processes'),
      tools: ['latency_test', 'port_scanner', 'security_audit'],
      first: 'latency_test',
    },
    {
      id: 'daily',
      title: t('Traiter des fichiers ou du texte', 'Work with files or text'),
      note: t('Renommer, comparer, convertir, QR code, empreinte', 'Rename, compare, convert, QR code, file hash'),
      tools: ['bulk_rename', 'text_diff', 'format_converter'],
      first: 'text_diff',
    },
  ];

  function onboardingDone() {
    try {
      return window.localStorage.getItem(ONBOARD_KEY) === '1';
    } catch {
      return false;
    }
  }

  function markOnboardingDone() {
    try {
      window.localStorage.setItem(ONBOARD_KEY, '1');
    } catch {
      /* stockage indisponible : l'écran se referme pour cette session */
    }
  }

  function renderOnboarding() {
    // Une fois l'intention choisie (ou passée), l'écran d'accueil reprend sa forme compacte.
    if (onboardingDone()) {
      onboarding.hidden = true;
      if (onboardingBuilt) {
        onboarding.replaceChildren();
        onboardingBuilt = false;
      }
      launch.hidden = false;
      return;
    }
    launch.hidden = true;
    // Déjà construit : on le garde tel quel, pour que le rafraîchissement des tuiles toutes les 2 s
    // ne recrée pas les cartes (survol, focus et animation d'entrée restent stables).
    if (onboardingBuilt) {
      onboarding.hidden = false;
      return;
    }
    onboardingBuilt = true;
    const choices = GOALS.filter((g) => byId(g.first)).map((g) =>
      h(
        'button',
        {
          type: 'button',
          class: 'onboarding-choice',
          onclick: () => {
            markOnboardingDone();
            api.open(g.first);
          },
        },
        h('span', { class: 'onboarding-choice-name', text: g.title }),
        h('span', { class: 'onboarding-choice-note', text: g.note }),
      ),
    );
    const dismiss = () => {
      markOnboardingDone();
      onboarding.hidden = true;
    };
    onboarding.replaceChildren(
      h('span', { class: 'onboarding-eyebrow', text: t('Bienvenue dans Multitool', 'Welcome to Multitool') }),
      h('h2', { class: 'onboarding-title', id: 'onboarding-title', text: t('Avant tout : que voulez-vous accomplir ?', 'First: what do you want to accomplish?') }),
      h('p', {
        class: 'onboarding-sub',
        text: t('Choisissez une intention. Multitool ouvre le bon outil et vous guide pour la suite.', 'Pick an intention. Multitool opens the right tool and guides you from there.'),
      }),
      h('div', { class: 'onboarding-choices', role: 'group', 'aria-label': t('Intentions', 'Intentions') }, ...choices),
      h(
        'div',
        { class: 'onboarding-foot' },
        h('span', { text: t(`Vous pourrez toujours explorer les ${api.utilities().length} outils ou chercher avec Ctrl+K.`, `You can still explore all ${api.utilities().length} tools or search with Ctrl+K.`) }),
        h('button', { type: 'button', class: 'btn btn-ghost', onclick: dismiss, text: t('Passer cette étape', 'Skip this step') }),
      ),
    );
    onboarding.hidden = false;
  }

  const STARTERS = [
    { id: 'connection_info', fr: 'Vérifier ma connexion', en: 'Check my connection' },
    { id: 'network_scanner', fr: 'Voir les appareils du réseau', en: 'See devices on the network' },
    { id: 'disk_usage', fr: 'Voir l’espace disque', en: 'Check disk space' },
    { id: 'security_audit', fr: 'Contrôler la sécurité', en: 'Run a security check' },
    { id: 'file_hash', fr: 'Calculer une empreinte de fichier', en: 'Hash a file' },
    { id: 'qr_generator', fr: 'Créer un code QR', en: 'Create a QR code' },
    { id: 'text_diff', fr: 'Comparer deux textes', en: 'Compare two texts' },
    { id: 'temp_cleaner', fr: 'Nettoyer les fichiers temporaires', en: 'Clean temporary files' },
  ];

  function usage() {
    try {
      return { recent: [], counts: {}, ...JSON.parse(window.localStorage.getItem(USAGE_KEY)) };
    } catch {
      return { recent: [], counts: {} };
    }
  }

  function byId(id) {
    return api.utilities().find((u) => u.id === id);
  }

  function primaryStarter() {
    const used = usage();
    const byUsage = STARTERS.find((s) => byId(s.id) && used.recent.includes(s.id));
    if (byUsage) return byUsage;
    const alertTool = computeAlerts().find((a) => a.tool && byId(a.tool))?.tool;
    if (alertTool) {
      const tool = byId(alertTool);
      return { id: alertTool, fr: `Ouvrir ${tool.name}`, en: `Open ${tool.name}` };
    }
    return STARTERS[0];
  }

  // Ce que montre le bloc « Par où commencer ? » : tant que rien n'y change, il n'est pas reconstruit.
  let launchShown = '';

  function renderLaunch() {
    const used = usage();
    const primary = primaryStarter();
    const primaryTool = byId(primary.id);
    const choices = [primary];
    for (const s of STARTERS) {
      if (choices.length >= 4) break;
      if (s.id !== primary.id && byId(s.id)) choices.push(s);
    }
    const recent = used.recent.map(byId).filter(Boolean).filter((u) => !choices.some((c) => c.id === u.id)).slice(0, 3);
    // Les relevés arrivent toutes les 2 s : sans cette comparaison, le bouton atteint au clavier disparaîtrait à chaque fois.
    const showing = JSON.stringify([choices.map((c) => [c.id, c.fr]), recent.map((u) => u.id)]);
    if (showing === launchShown) return;
    launchShown = showing;
    const focused = launch.contains(document.activeElement) ? document.activeElement.dataset.tool : null;

    const buttons = choices.map((s, index) =>
      h(
        'button',
        {
          type: 'button',
          'data-tool': s.id,
          class: `dash-suggestion${index === 0 ? ' is-primary' : ''}`,
          onclick: () => api.open(s.id),
        },
        h('span', { text: I18N.isEn ? s.en : s.fr }),
        index === 0 ? h('span', { class: 'dash-suggestion-note', text: t('Recommandé', 'Recommended') }) : null,
      ),
    );
    for (const u of recent) {
      buttons.push(
        h(
          'button',
          { type: 'button', 'data-tool': u.id, class: 'dash-suggestion', onclick: () => api.open(u.id) },
          h('span', { text: u.name }),
          h('span', { class: 'dash-suggestion-note', text: t('Reprendre', 'Resume') }),
        ),
      );
    }
    launch.replaceChildren(
      h('h2', { class: 'dash-launch-title', text: t('Par où commencer ?', 'Where to start?') }),
      h('p', {
        class: 'dash-launch-hint',
        text: primaryTool
          ? t(`Un point de départ : ${primaryTool.description}`, `A good starting point: ${primaryTool.description}`)
          : t('Choisissez une action, ou recherchez ce que vous voulez faire avec Ctrl+K.', 'Choose an action, or search what you want to do with Ctrl+K.'),
      }),
      h('div', { class: 'dash-suggestions', role: 'group', 'aria-label': t('Suggestions', 'Suggestions') }, ...buttons),
    );
    if (focused) (buttons.find((b) => b.dataset.tool === focused) || buttons[0]).focus();
  }

  /* ---------- Formats ---------- */

  function bytes(value) {
    const units = I18N.isEn ? ['B', 'KB', 'MB', 'GB', 'TB'] : ['o', 'Ko', 'Mo', 'Go', 'To'];
    let v = value;
    let i = 0;
    while (v >= 1024 && i < units.length - 1) {
      v /= 1024;
      i += 1;
    }
    const text = i === 0 || v >= 100 ? Math.round(v).toString() : v.toFixed(1).replace('.', I18N.isEn ? '.' : ',');
    return `${text} ${units[i]}`;
  }

  const rate = (value) => `${bytes(value)}/s`;

  function duration(seconds) {
    const d = Math.floor(seconds / 86400);
    const hh = Math.floor((seconds % 86400) / 3600);
    const m = Math.floor((seconds % 3600) / 60);
    if (d) return `${d} ${t('j', 'd')} ${hh} h`;
    if (hh) return `${hh} h ${String(m).padStart(2, '0')} min`;
    return `${m} min`;
  }

  const pct = (part, total) => (total ? Math.round((part / total) * 100) : 0);

  function ago(date) {
    const s = Math.max(0, Math.round((Date.now() - date.getTime()) / 1000));
    if (s < 60) return t("à l'instant", "just now");
    if (s < 3600) return t(`il y a ${Math.floor(s / 60)} min`, `${Math.floor(s / 60)} min ago`);
    if (s < 86400) return t(`il y a ${Math.floor(s / 3600)} h`, `${Math.floor(s / 3600)} h ago`);
    return t(`il y a ${Math.floor(s / 86400)} j`, `${Math.floor(s / 86400)} d ago`);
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
            title: t(`Disque ${disk.mount || disk.name} presque plein (${used} % utilisé)`, `Disk ${disk.mount || disk.name} almost full (${used}% used)`),
            detail: t(`Il reste ${bytes(disk.free)}. L'analyseur d'espace disque montre ce qui occupe la place.`, `${bytes(disk.free)} left. The disk space analyzer shows what takes up the room.`),
            tool: 'disk_usage',
          });
        }
      }
      const ram = pct(status.memory_used, status.memory_total);
      if (ram >= RAM_WARN) {
        alerts.push({ level: 'warning', title: t(`Mémoire très sollicitée (${ram} %)`, `Memory under heavy load (${ram}%)`), detail: t('Fermez des programmes ou consultez le gestionnaire de démarrage.', 'Close some programs or check the startup manager.'), tool: 'startup_manager' });
      }
      if (cpuHistory.length >= 5 && cpuHistory.slice(-5).every((v) => v >= CPU_WARN)) {
        alerts.push({ level: 'warning', title: t('Processeur saturé depuis plusieurs secondes', 'Processor saturated for several seconds'), detail: t(`Utilisation : ${Math.round(cpuHistory[cpuHistory.length - 1])} %.`, `Usage: ${Math.round(cpuHistory[cpuHistory.length - 1])}%.`) });
      }
      const days = status.uptime_seconds / 86400;
      if (days >= UPTIME_WARN_DAYS) {
        alerts.push({ level: 'info', title: t(`Machine allumée depuis ${Math.floor(days)} jours`, `Machine on for ${Math.floor(days)} days`), detail: t('Un redémarrage applique les mises à jour en attente.', 'A restart applies the pending updates.') });
      }
    }
    const update = api.update();
    if (update) {
      alerts.push({ level: 'info', title: t(`Multitool ${update.version} est disponible`, `Multitool ${update.version} is available`), detail: t(`Vous utilisez la version ${update.current}. Le bandeau en bas à droite permet de l'installer.`, `You are using version ${update.current}. The banner at the bottom right lets you install it.`) });
    }
    for (const entry of api.results()) {
      // Un relevé d'un lancement précédent compte encore une semaine ; sa date est rappelée dans l'alerte.
      if (entry.restored && Date.now() - entry.at.getTime() > 7 * 86400000) continue;
      const found = judge(entry);
      if (found) alerts.push({ ...found, detail: `${entry.restored ? `Relevé ${ago(entry.at)}. ` : ''}${found.detail}`, tool: entry.id, when: entry.at });
    }
    return alerts.sort((a, b) => SEVERITY[a.level] - SEVERITY[b.level]);
  }

  /** Ligne d'un résultat par son libellé (français ou anglais : le moteur écrit les libellés dans la langue choisie). */
  const rowOf = (output, labels) => (output.table || []).find((row) => [].concat(labels).some((label) => row.label.startsWith(label)));

  /** Lit le résultat de certains outils pour en tirer un niveau ; null si tout va bien ou si l'outil n'a pas de verdict. */
  function judge(entry) {
    const out = entry.output;
    if (entry.id === 'security_audit') {
      const serious = Number((rowOf(out, ['Points graves', 'Serious issues']) || {}).value);
      if (serious > 0) return { level: 'critical', title: t(`Audit de sécurité : ${serious} point(s) grave(s)`, `Security audit: ${serious} serious issue(s)`), detail: t('Ouvrez le résultat : chaque point explique comment le corriger.', 'Open the result: each issue explains how to fix it.') };
    } else if (entry.id === 'tls_cert') {
      const trust = rowOf(out, ['Confiance', 'Trust']);
      if (trust && (trust.value.startsWith('NON DE CONFIANCE') || trust.value.startsWith('NOT TRUSTED'))) return { level: 'warning', title: t('Certificat TLS non fiable', 'Untrusted TLS certificate'), detail: trust.value };
    } else if (entry.id === 'file_scanner') {
      const verdict = rowOf(out, 'Verdict');
      if (verdict && !(verdict.value.startsWith('Aucun signe') || verdict.value.startsWith('No sign'))) return { level: 'critical', title: t('Fichier analysé jugé suspect', 'Scanned file judged suspicious'), detail: verdict.value };
    }
    return null;
  }

  /** Une ligne de synthèse pour un résultat quelconque. */
  function summarize(output) {
    if (output.table && output.table.length) {
      const [first, second] = output.table;
      return [first, second].filter(Boolean).map((r) => t(`${r.label} : ${r.value}`, `${r.label}: ${r.value}`)).join(' · ');
    }
    if (output.grid && output.grid.rows.length) return t(`${output.grid.rows.length} ligne(s)`, `${output.grid.rows.length} row(s)`);
    if (output.selection && output.selection.rows.length) return t(`${output.selection.rows.length} élément(s)`, `${output.selection.rows.length} item(s)`);
    if (output.text) return output.text.split('\n').find((l) => l.trim()) || '';
    return t('Terminé', 'Done');
  }

  /* ---------- Rendu ---------- */

  const LEVEL_LABEL = { critical: t('Critique', 'Critical'), warning: t('À surveiller', 'Needs attention'), info: t('Information', 'Information') };

  function toolLink(id, text) {
    const utility = api.utilities().find((u) => u.id === id);
    if (!utility) return null;
    return h('button', { type: 'button', class: 'tile-link', onclick: () => api.open(id), text: text || utility.name });
  }

  /** Tuile d'état d'une clé (`cpu`, `memory`, `network`, `uptime`) ; `status` est supposé disponible. */
  function renderStatusTile(id) {
    const s = status;
    const cpu = Math.round(s.cpu_percent);
    const ram = pct(s.memory_used, s.memory_total);
    switch (id) {
      case 'cpu':
        return tile(t('Processeur', 'Processor'), 'tile-metric', metric(String(cpu), '%'), meter(cpu, cpu >= CPU_WARN ? 'warn' : '', t('Utilisation du processeur', 'Processor usage')), sparkline(cpuHistory), h('p', { class: 'tile-note', text: t(`${s.cpu_count} cœurs logiques`, `${s.cpu_count} logical cores`) }));
      case 'memory':
        return tile(t('Mémoire', 'Memory'), 'tile-metric', metric(String(ram), '%'), meter(ram, ram >= RAM_WARN ? 'warn' : '', t('Mémoire utilisée', 'Memory used')), h('p', { class: 'tile-note', text: t(`${bytes(s.memory_used)} sur ${bytes(s.memory_total)}`, `${bytes(s.memory_used)} of ${bytes(s.memory_total)}`) }));
      case 'network':
        return tile(
          t('Réseau', 'Network'),
          'tile-metric',
          h('p', { class: 'rates' }, h('span', { class: 'rate-label', text: t('Reçu', 'Received') }), h('span', { class: 'rate-value', text: rate(s.net_down) })),
          h('p', { class: 'rates' }, h('span', { class: 'rate-label', text: t('Émis', 'Sent') }), h('span', { class: 'rate-value', text: rate(s.net_up) })),
          h('p', { class: 'tile-note' }, toolLink('connection_info', t('Détail de ma connexion', 'Details of my connection'))),
        );
      default:
        return tile(t('Activité', 'Activity'), 'tile-metric', metric(duration(s.uptime_seconds), ''), h('p', { class: 'tile-note', text: t('depuis le dernier démarrage', 'since the last startup') }));
    }
  }

  const unavailableTile = () => h('section', { class: 'tile tile-wide' }, h('p', { class: 'tile-empty', text: t("L'état de la machine n'est pas disponible dans cet aperçu.", "Machine status is not available in this preview.") }));

  function renderDisks() {
    const disks = status ? status.disks : [];
    const rows = disks.map((disk) => {
      const used = pct(disk.total - disk.free, disk.total);
      const level = used >= DISK_CRIT ? 'crit' : used >= DISK_WARN ? 'warn' : '';
      return h(
        'li',
        { class: 'disk' },
        h('div', { class: 'disk-head' }, h('span', { class: 'disk-name', text: disk.mount || disk.name }), h('span', { class: 'disk-free', text: t(`${bytes(disk.free)} libres sur ${bytes(disk.total)}`, `${bytes(disk.free)} free of ${bytes(disk.total)}`) })),
        meter(used, level, t(`Espace utilisé sur ${disk.mount || disk.name}`, `Space used on ${disk.mount || disk.name}`)),
        h('p', { class: 'disk-note' }, t(`${used} % utilisé`, `${used}% used`), level ? h('strong', { class: 'flag', text: level === 'crit' ? t(' · presque plein', ' · almost full') : t(' · à surveiller', ' · to watch') }) : null),
      );
    });
    return tile(
      t('Disques', 'Disks'),
      'tile-wide',
      rows.length ? h('ul', { class: 'disk-list', role: 'list' }, ...rows) : h('p', { class: 'tile-empty', text: t('Aucun disque détecté.', 'No disk detected.') }),
      h('p', { class: 'tile-note' }, toolLink('disk_usage', t("Voir ce qui occupe la place", "See what takes up the space")), ' ', toolLink('temp_cleaner', t('Nettoyer les fichiers temporaires', 'Clean the temporary files'))),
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
              h('div', { class: 'alert-body' }, h('p', { class: 'alert-title', text: a.title }), h('p', { class: 'alert-detail', text: a.detail }), a.tool ? toolLink(a.tool, t('Ouvrir l’outil', 'Open the tool')) : null),
            ),
          ),
        )
      : h('p', { class: 'tile-empty', text: t('Rien à signaler : disques, mémoire et résultats récents sont normaux.', 'Nothing to report: disks, memory and recent results are normal.') });
    return tile(t('Alertes', 'Alerts'), 'tile-alerts', body);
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
      body = h('div', { class: 'tile-empty' }, h('p', { text: t("Aucun outil lancé pour l'instant. Commencez par connaître votre connexion : ses informations servent aux autres outils.", "No tool run yet. Start by getting to know your connection: its information is used by the other tools.") }), toolLink('connection_info', t('Informations sur ma connexion', 'My connection information')));
    }
    return tile(t('Derniers résultats', 'Latest results'), 'tile-results', body);
  }

  function renderShortcuts() {
    const first = new Map();
    for (const u of api.utilities()) if (!first.has(u.category)) first.set(u.category, u);
    return tile(
      t('Raccourcis', 'Shortcuts'),
      'tile-shortcuts',
      h('ul', { class: 'shortcut-list', role: 'list' }, ...[...first.values()].map((u) => h('li', {}, h('button', { type: 'button', class: 'shortcut', onclick: () => api.open(u.id) }, h('span', { class: 'shortcut-name', text: u.name }), h('span', { class: 'shortcut-cat', text: u.category, lang: 'fr' }))))),
    );
  }

  /** Les tuiles à afficher, dans l'ordre choisi. Sans relevé de la machine, un seul message remplace toutes les tuiles d'état. */
  function visibleTiles() {
    const nodes = [];
    let unavailable = false;
    for (const id of layout.order) {
      if (layout.hidden.includes(id)) continue;
      if (id === 'alerts') nodes.push(renderAlerts());
      else if (id === 'results') nodes.push(renderResults());
      else if (id === 'shortcuts') nodes.push(renderShortcuts());
      else if (!status) {
        if (!unavailable) nodes.push(unavailableTile());
        unavailable = true;
      } else if (id === 'disks') nodes.push(renderDisks());
      else nodes.push(renderStatusTile(id));
    }
    if (!nodes.length) {
      nodes.push(h('section', { class: 'tile tile-wide' }, h('p', { class: 'tile-empty', text: t('Aucune tuile affichée. Le bouton « Tuiles », en bas à gauche, permet d’en choisir.', 'No tile shown. The “Tiles” button, at the bottom left, lets you choose some.') })));
    }
    return nodes;
  }

  /** Entrée en « éventail de cartes » : chaque carte se pose avec un léger décalage, comme une main que l'on ouvre. */
  function dealIn() {
    if (!home || typeof home.animate !== 'function') return;
    if (window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches) return;
    const items = [...home.querySelectorAll('.onboarding-choice, .dash-suggestion, .tile')].filter((el) => el.offsetParent !== null).slice(0, 18);
    items.forEach((el, index) => {
      const tilt = index % 2 === 0 ? -0.7 : 0.7;
      el.animate(
        [
          { opacity: 0, transform: `translate3d(0, 22px, 0) scale(0.95) rotate(${tilt}deg)` },
          { opacity: 1, transform: 'none' },
        ],
        { duration: 480, delay: Math.min(index * 45, 380), easing: 'cubic-bezier(0.2, 0.8, 0.2, 1)', fill: 'backwards' },
      );
    });
  }

  function render() {
    renderOnboarding();
    renderLaunch();
    // Remplacement en bloc : pas de décalage, et le focus est conservé sur le même bouton.
    const focusedKey = document.activeElement && grid.contains(document.activeElement) ? document.activeElement.textContent : null;
    grid.replaceChildren(...visibleTiles());
    if (focusedKey) {
      const again = [...grid.querySelectorAll('button')].find((b) => b.textContent === focusedKey);
      if (again) again.focus();
    }
    if (status) {
      subtitle.textContent = `${status.host || t('Cette machine', 'This machine')} · ${status.os}`.trim();
    }
    // Première image de l'accueil (ou retour depuis un outil) : la pile de cartes se distribue.
    if (pendingDeal && (status || failures >= 2)) {
      pendingDeal = false;
      requestAnimationFrame(dealIn);
    }
  }

  /* ---------- Personnalisation (afficher, masquer, ranger les tuiles) ---------- */

  let editing = false;
  let editorBuilt = false;
  let editorList = null;
  let editorStatus = null;

  const labelOf = (id) => TILES.find((t) => t.id === id).label;

  function announce(text) {
    if (editorStatus) editorStatus.textContent = text;
  }

  function changed() {
    saveLayout();
    // Hors de l'accueil, rien à redessiner : le choix s'appliquera à son ouverture.
    if (visible) render();
  }

  function toggleTile(id) {
    const at = layout.hidden.indexOf(id);
    if (at >= 0) layout.hidden.splice(at, 1);
    else layout.hidden.push(id);
    announce(layout.hidden.includes(id) ? t(`« ${labelOf(id)} » masquée.`, `“${labelOf(id)}” hidden.`) : t(`« ${labelOf(id)} » affichée.`, `“${labelOf(id)}” shown.`));
    changed();
  }

  function moveTile(id, delta) {
    const from = layout.order.indexOf(id);
    const to = from + delta;
    if (from < 0 || to < 0 || to >= layout.order.length) return;
    [layout.order[from], layout.order[to]] = [layout.order[to], layout.order[from]];
    announce(t(`« ${labelOf(id)} » : position ${to + 1} sur ${layout.order.length}.`, `“${labelOf(id)}”: position ${to + 1} of ${layout.order.length}.`));
    changed();
    // Un bouton qui n'a plus de raison d'être actif (bord de la liste) passe le focus à son voisin.
    const edge = delta < 0 ? to === 0 : to === layout.order.length - 1;
    fillEditorList(`${edge ? (delta < 0 ? 'down' : 'up') : delta < 0 ? 'up' : 'down'}-${id}`);
  }

  function fillEditorList(focusKey) {
    const last = layout.order.length - 1;
    editorList.replaceChildren(
      ...layout.order.map((id, index) => {
        const name = labelOf(id);
        return h(
          'li',
          { class: 'dash-editor-row' },
          h(
            'label',
            { class: 'dash-editor-name' },
            h('input', { type: 'checkbox', checked: !layout.hidden.includes(id), 'data-key': `show-${id}`, onchange: () => toggleTile(id) }),
            ` ${name}`,
          ),
          h('button', { type: 'button', class: 'btn btn-ghost', 'data-key': `up-${id}`, 'aria-label': t(`Monter « ${name} »`, `Move up “${name}”`), disabled: index === 0, onclick: () => moveTile(id, -1), text: t('Monter', 'Move up') }),
          h('button', { type: 'button', class: 'btn btn-ghost', 'data-key': `down-${id}`, 'aria-label': t(`Descendre « ${name} »`, `Move down “${name}”`), disabled: index === last, onclick: () => moveTile(id, 1), text: t('Descendre', 'Move down') }),
        );
      }),
    );
    if (focusKey) {
      const target = editorList.querySelector(`[data-key="${focusKey}"]`);
      if (target) target.focus();
    }
  }

  function buildEditor() {
    editorBuilt = true;
    editorList = h('ul', { class: 'dash-editor-list', role: 'list' });
    editorStatus = h('p', { class: 'sr-only', role: 'status' });
    editor.append(
      h('h2', { class: 'tile-title', id: 'dash-editor-title', text: t('Personnaliser le tableau de bord', 'Customize the dashboard') }),
      h('p', { class: 'tile-note', text: t('Cochez les tuiles à afficher et changez leur ordre avec « Monter » et « Descendre ». Vos choix sont gardés sur cet ordinateur.', 'Tick the tiles to show and change their order with “Move up” and “Move down”. Your choices are kept on this computer.') }),
      editorList,
      h(
        'div',
        { class: 'dash-editor-actions' },
        h('button', {
          type: 'button',
          class: 'btn btn-ghost',
          text: t('Rétablir l’affichage par défaut', 'Restore the default layout'),
          onclick: () => {
            layout = defaultLayout();
            announce(t('Affichage par défaut rétabli.', 'Default layout restored.'));
            changed();
            fillEditorList('show-cpu');
          },
        }),
        h('button', { type: 'button', class: 'btn btn-ghost', text: t('Terminé', 'Done'), onclick: () => setEditing(false, true) }),
      ),
      editorStatus,
    );
    editor.addEventListener('keydown', (event) => {
      if (event.key === 'Escape') {
        event.preventDefault();
        event.stopPropagation();
        setEditing(false, true);
      }
    });
  }

  function setEditing(on, restoreFocus) {
    editing = on;
    customizeButton.setAttribute('aria-expanded', String(on));
    editor.hidden = !on;
    if (on) {
      if (!editorBuilt) buildEditor();
      announce('');
      fillEditorList('show-' + layout.order[0]);
    } else if (restoreFocus) {
      customizeButton.focus();
    }
  }

  customizeButton.addEventListener('click', () => setEditing(!editing, true));
  // Clic à côté : le panneau se ferme. `composedPath` et non `closest` : « Monter » et « Descendre » redessinent la liste, le
  // bouton cliqué n'est donc déjà plus dans la page ici.
  document.addEventListener('click', (event) => {
    if (editing && !event.composedPath().includes(editor.parentElement)) setEditing(false, false);
  });

  /* ---------- Relevés ---------- */

  async function poll() {
    if (!api.invoke) return;
    try {
      status = await api.invoke('machine_status');
      failures = 0;
      cpuHistory.push(status.cpu_percent);
      if (cpuHistory.length > HISTORY) cpuHistory.shift();
      liveText.textContent = t('En direct', 'Live');
      liveBox.classList.remove('is-stale');
    } catch {
      failures += 1;
      if (failures >= 2) {
        liveText.textContent = t('Relevé interrompu', 'Reading interrupted');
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
      pendingDeal = true;
      render();
      poll().then(schedule);
    },
    hide() {
      visible = false;
      pendingDeal = false;
      clearTimeout(timer);
      if (editing) setEditing(false, false);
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
