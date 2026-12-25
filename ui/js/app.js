// Interface de Multitool.
// Rien n'est codé en dur ici : la liste, les formulaires et les résultats sont
// construits à partir de ce que déclarent les utilitaires côté Rust.
(() => {
  'use strict';

  const I18N = window.MultitoolI18n;
  const { t } = I18N;

  const tauri = window.__TAURI__;
  const invoke = tauri && tauri.core ? tauri.core.invoke : null;
  const theme = window.MultitoolTheme;

  const $ = (selector) => document.querySelector(selector);
  const els = {
    nav: $('#utility-nav'),
    search: $('#search'),
    banner: $('#banner'),
    empty: $('#empty-state'),
    panel: $('#utility-panel'),
    category: $('#utility-category'),
    main: $('#main'),
    homeLink: $('#home-link'),
    watchLink: $('#watch-link'),
    watchAdd: $('#watch-add'),
    title: $('#utility-title'),
    description: $('#utility-description'),
    form: $('#utility-form'),
    fields: $('#utility-fields'),
    run: $('#run-button'),
    readout: $('#readout'),
    readoutBody: $('#readout-body'),
    readoutTitle: $('#readout-title'),
    copy: $('#copy-result'),
    pdf: $('#export-pdf'),
    csv: $('#export-csv'),
    json: $('#export-json'),
    svg: $('#export-svg'),
    download: $('#export-download'),
    compare: $('#compare-result'),
    history: $('#history'),
    themeSelect: $('#theme-select'),
    scaleSelect: $('#scale-select'),
    designSelect: $('#design-select'),
    langSelect: $('#lang-select'),
    contrast: $('#contrast-toggle'),
    helpButton: $('#help-button'),
    helpDialog: $('#help-dialog'),
    helpTitle: $('#help-title'),
    helpBody: $('#help-body'),
    helpClose: $('#help-close'),
    settingsToggle: $('#settings-toggle'),
    settingsMenu: $('#settings-menu'),
    historyMode: $('#history-mode'),
    historyStatus: $('#history-status'),
    historyUnlock: $('#history-unlock'),
    historyPassword: $('#history-password'),
    historyClear: $('#history-clear'),
    announce: $('#announce'),
    favorite: $('#favorite-button'),
    profileBar: $('#profile-bar'),
    profileSelect: $('#profile-select'),
    profileSave: $('#profile-save'),
    profileDelete: $('#profile-delete'),
  };

  const COPY_LABEL = t('Copier le résultat', 'Copy the result');
  const PDF_LABEL = t('Exporter en PDF', 'Export as PDF');
  const FOLDERS_KEY = 'multitool.folders';
  const RUN_LABEL = t('Exécuter', 'Run');
  const LIVE_LABEL = t('Démarrer l’écoute', 'Start listening');
  const HISTORY_LIMIT = 10;
  const state = {
    // Mémoire de session : un dossier par utilitaire (réglages saisis, historique des exécutions,
    // exécution en cours). Elle ne vit qu'en mémoire de la fenêtre : jamais écrite sur le disque,
    // elle disparaît à la fermeture complète du logiciel.
    sessions: new Map(),
    utilities: [],
    selectedId: null,
    lastText: '',
    lastRun: null,
    lastOutput: null,
    pdfTimer: null,
    copyTimer: null,
    runId: 0, // identifie l'exécution en cours : ignore les messages d'une exécution terminée
    elevationSkipped: new Set(), // utilitaires pour lesquels l’utilisateur a choisi « Continuer sans » droits administrateur
    running: false,
    runningId: null, // utilitaire en cours d'exécution
  };

  const store = {
    get(key) {
      try {
        return localStorage.getItem(key);
      } catch {
        return null;
      }
    },
    set(key, value) {
      try {
        localStorage.setItem(key, value);
      } catch {
        /* stockage indisponible */
      }
    },
  };

  /** Crée un élément DOM. Les textes passent par textContent : aucun HTML injecté. */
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

  /**
   * Empêche la coupure de ligne au milieu d'un mot à trait d'union (« yt-dlp »
   * ne doit pas finir en « yt- / dlp »). Les caractères restent les mêmes : un
   * copier-coller d'une commande fonctionne toujours.
   */
  const HYPHENATED = /\b[\p{L}\d]+(?:-[\p{L}\d]+)+\b/gu;

  function softText(text) {
    const nodes = [];
    let last = 0;
    for (const match of text.matchAll(HYPHENATED)) {
      if (match[0].length > 20) continue;
      if (match.index > last) nodes.push(text.slice(last, match.index));
      nodes.push(h('span', { class: 'nowrap', text: match[0] }));
      last = match.index + match[0].length;
    }
    if (last < text.length) nodes.push(text.slice(last));
    return nodes;
  }

  const normalize = (text) =>
    text.normalize('NFD').replace(/\p{Diacritic}/gu, '').toLowerCase();

  const current = () => state.utilities.find((u) => u.id === state.selectedId);

  function sessionOf(id) {
    if (!state.sessions.has(id)) {
      state.sessions.set(id, {
        values: null, // réglages saisis dans le formulaire
        history: window.MultitoolHistory.load(id), // exécutions réussies (celles des lancements précédents comprises), la plus récente en premier
        compare: false, // afficher la comparaison avec le relevé précédent
        shown: null, // entrée de l'historique affichée
        error: null, // dernier échec (affiché tant qu'on n'a pas relancé)
        progress: null, // avancement de l'exécution en cours
      });
    }
    return state.sessions.get(id);
  }

  function announce(message) {
    els.announce.textContent = '';
    // Léger délai pour que les lecteurs d'écran relisent un message identique.
    setTimeout(() => (els.announce.textContent = message), 50);
  }

  /* ---------- Liste des utilitaires ---------- */

  function renderNav() {
    const raw = els.search.value.trim();
    const query = normalize(raw);
    els.nav.replaceChildren();

    if (!state.utilities.length) {
      els.nav.append(h('p', { class: 'nav-empty', text: t('Aucun utilitaire disponible.', 'No utility available.') }));
      return;
    }

    const matches = state.utilities.filter(
      (u) => !query || normalize(`${u.name} ${u.description} ${u.category}`).includes(query),
    );
    if (!matches.length) {
      els.nav.append(h('p', { class: 'nav-empty', text: t(`Aucun utilitaire ne correspond à « ${raw} ».`, `No utility matches “${raw}”.`) }));
      return;
    }

    const groups = new Map();
    for (const utility of matches) {
      if (!groups.has(utility.category)) groups.set(utility.category, []);
      groups.get(utility.category).push(utility);
    }

    // Chaque catégorie est un menu déroulant indépendant. Pendant une recherche, tout ce qui correspond est
    // déplié (sans toucher au choix mémorisé) ; sinon on respecte les catégories ouvertes par l'utilisateur.
    const remembered = readNavOpen();
    const selected = state.utilities.find((u) => u.id === state.selectedId);
    const firstOpen = selected ? selected.category : [...groups.keys()][0];
    const isOpen = (category) => Boolean(query) || (remembered ? remembered.has(category) : category === firstOpen);

    // Favoris : un groupe fixe en tête, hors recherche (les outils y figurent aussi dans leur famille).
    const favoriteIds = window.MultitoolProfiles.favorites();
    const favoriteTools = query ? [] : favoriteIds.map((id) => state.utilities.find((u) => u.id === id)).filter(Boolean);
    if (favoriteTools.length) {
      const list = h('ul', { class: 'nav-list', role: 'list', 'aria-labelledby': 'nav-favorites-title' });
      for (const utility of favoriteTools) {
        list.append(
          h('li', {}, h('button', {
            type: 'button',
            class: 'nav-item',
            title: utility.description,
            'aria-current': utility.id === state.selectedId ? 'true' : null,
            onclick: () => selectUtility(utility.id),
            text: utility.name,
          })),
        );
      }
      els.nav.append(
        h('section', { class: 'nav-group nav-favorites' }, h('h2', { class: 'nav-group-title', id: 'nav-favorites-title', text: 'Favorites', lang: 'en' }), list),
      );
    }

    let index = 0;
    for (const [category, items] of groups) {
      index += 1;
      const listId = `nav-list-${index}`;
      const open = isOpen(category);
      const list = h('ul', { class: 'nav-list', role: 'list', id: listId, hidden: !open });
      for (const utility of items) {
        const button = h('button', {
          type: 'button',
          class: 'nav-item',
          title: utility.description,
          'aria-current': utility.id === state.selectedId ? 'true' : null,
          onclick: () => selectUtility(utility.id),
          text: utility.name,
        });
        list.append(h('li', {}, button));
      }
      const toggle = h(
        'button',
        {
          type: 'button',
          class: 'nav-group-toggle',
          'aria-expanded': String(open),
          'aria-controls': listId,
          'data-category': category,
          onclick: () => toggleNavGroup(toggle, list, Boolean(query)),
        },
        h('span', { class: 'nav-chevron', 'aria-hidden': 'true' }),
        h('span', { class: 'nav-group-name', text: navTitle(category), lang: 'en' }),
        h('span', { class: 'nav-count', text: String(items.length), title: `${items.length} utilitaire(s)` }),
      );
      els.nav.append(h('section', { class: 'nav-group' }, h('h2', { class: 'nav-group-title' }, toggle), list));
    }
  }

  const NAV_OPEN_KEY = 'multitool.nav-open';

  /** Catégories ouvertes par l'utilisateur ; `null` tant qu'il n'a rien choisi. */
  function readNavOpen() {
    try {
      const value = JSON.parse(store.get(NAV_OPEN_KEY));
      return Array.isArray(value) ? new Set(value) : null;
    } catch {
      return null;
    }
  }

  function saveNavOpen() {
    const open = [...els.nav.querySelectorAll('.nav-group-toggle[aria-expanded="true"]')].map((b) => b.dataset.category);
    store.set(NAV_OPEN_KEY, JSON.stringify(open));
  }

  function toggleNavGroup(toggle, list, searching) {
    const open = toggle.getAttribute('aria-expanded') !== 'true';
    toggle.setAttribute('aria-expanded', String(open));
    list.hidden = !open;
    if (!searching) saveNavOpen();
  }

  /** Déplie la catégorie d'un utilitaire choisi (par exemple depuis Ctrl+K) et mémorise ce choix. */
  // ---------- Aide de l'outil : fenêtre modale avec fondu ----------
  const helpCache = new Map();

  async function loadHelp(id) {
    if (helpCache.has(id)) return helpCache.get(id);
    let doc = null;
    // Fiche anglaise dans help/en/ ; sans elle, la fiche française vaut mieux que pas d'aide du tout.
    for (const folder of I18N.isEn ? ['help/en/', 'help/'] : ['help/']) {
      try {
        const response = await fetch(`${folder}${encodeURIComponent(id)}.json`);
        if (response.ok) {
          doc = await response.json();
          break;
        }
      } catch {
        doc = null;
      }
    }
    helpCache.set(id, doc);
    return doc;
  }

  function section(title, ...nodes) {
    return [h('h3', { text: title }), ...nodes];
  }

  function renderHelp(utility, doc) {
    const body = els.helpBody;
    body.replaceChildren();
    if (!doc) {
      body.append(h('p', { class: 'help-missing', text: t("Pas encore d'aide écrite pour cet outil.", "There is no written help for this tool yet.") }));
      return;
    }
    const labelOf = (fieldId) => (utility.fields.find((f) => f.id === fieldId) || {}).label || fieldId;
    // Pour une liste de choix, l'exemple montre le libellé du choix et non sa valeur interne (« similar »).
    const shownValue = (fieldId, value) => {
      const field = utility.fields.find((f) => f.id === fieldId);
      const option = field && field.kind && field.kind.options ? field.kind.options.find((o) => o.value === String(value)) : null;
      return option ? option.label : String(value);
    };
    body.append(h('p', { text: doc.intro }));
    if (doc.steps && doc.steps.length) {
      body.append(...section(t("Comment s'en servir", "How to use it"), h('ol', {}, ...doc.steps.map((text) => h('li', { text })))));
    }
    if (doc.example) {
      const rows = Object.entries(doc.example.values || {}).map(([key, value]) =>
        h('tr', {}, h('th', { scope: 'row', text: labelOf(key) }), h('td', { text: shownValue(key, value) })),
      );
      const nodes = [];
      if (doc.example.title) nodes.push(h('p', { text: doc.example.title }));
      if (rows.length) nodes.push(h('table', { class: 'help-values' }, h('tbody', {}, ...rows)));
      nodes.push(
        h('img', {
          class: 'help-shot',
          src: `help/img/${encodeURIComponent(utility.id)}.png`,
          alt: doc.example.alt || t(`Capture d'écran de l'outil ${utility.name} avec l'exemple ci-dessus`, `Screenshot of the ${utility.name} tool with the example above`),
          loading: 'lazy',
        }),
      );
      if (doc.example.caption) nodes.push(h('p', { class: 'help-caption', text: doc.example.caption }));
      body.append(...section(t('Exemple', 'Example'), ...nodes));
    }
    if (doc.tips && doc.tips.length) {
      body.append(...section(t('Bon à savoir', 'Good to know'), h('ul', {}, ...doc.tips.map((text) => h('li', { text })))));
    }
  }

  let helpReturnFocus = null;

  async function openHelp() {
    const utility = current();
    if (!utility || els.helpDialog.open) return;
    helpReturnFocus = document.activeElement;
    els.helpTitle.textContent = t(`Aide : ${utility.name.trim()}`, `Help: ${utility.name.trim()}`);
    renderHelp(utility, await loadHelp(utility.id));
    els.helpBody.scrollTop = 0;
    els.helpDialog.showModal();
    // Le navigateur doit peindre l'état « fermé » une fois avant que la classe lance la transition.
    requestAnimationFrame(() => requestAnimationFrame(() => els.helpDialog.classList.add('is-open')));
    els.helpClose.focus();
  }

  function closeHelp() {
    if (!els.helpDialog.open) return;
    const reduced = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    els.helpDialog.classList.remove('is-open');
    const finish = () => {
      if (els.helpDialog.open) els.helpDialog.close();
      if (helpReturnFocus && helpReturnFocus.focus) helpReturnFocus.focus();
    };
    if (reduced) finish();
    else setTimeout(finish, 280);
  }

  // Titres des familles du menu de gauche : affichés en anglais (volontaire), les données restent en français.
  const NAV_TITLES = { Réseau: 'Network', Fichiers: 'Files', Internet: 'Internet', Sécurité: 'Security', Système: 'System', Texte: 'Text' };
  const navTitle = (category) => NAV_TITLES[category] || category;

  function revealCategory(category) {
    const open =
      readNavOpen() ||
      new Set([...els.nav.querySelectorAll('.nav-group-toggle[aria-expanded="true"]')].map((b) => b.dataset.category));
    if (!open.has(category)) {
      open.add(category);
      store.set(NAV_OPEN_KEY, JSON.stringify([...open]));
    }
  }

  /* ---------- Formulaire ---------- */

  /** Derniers dossiers choisis, par utilitaire et par champ. */
  function readFolders() {
    try {
      return JSON.parse(store.get(FOLDERS_KEY)) || {};
    } catch {
      return {};
    }
  }

  const folderKey = (utility, field) => `${utility.id}:${field.id}`;

  function rememberFolders(utility, values) {
    const folders = readFolders();
    for (const field of utility.fields) {
      if (field.kind.type === 'folder' && values[field.id]) folders[folderKey(utility, field)] = values[field.id];
    }
    store.set(FOLDERS_KEY, JSON.stringify(folders));
  }

  /** Ouvre la boîte de dialogue du système pour choisir un dossier. */
  async function browseFolder(input, directory = true) {
    const dialog = tauri && tauri.dialog;
    if (!dialog) {
      announce(t(`Le choix d’un ${directory ? 'dossier' : 'fichier'} est disponible dans l’application. Saisissez le chemin à la main.`, `Choosing a ${directory ? 'folder' : 'file'} is available in the application. Type the path by hand.`));
      input.focus();
      return;
    }
    try {
      const picked = await dialog.open({
        directory,
        multiple: false,
        defaultPath: input.value.trim() || undefined,
        title: directory ? t('Choisir le dossier', 'Choose the folder') : t('Choisir le fichier', 'Choose the file'),
      });
      if (typeof picked === 'string' && picked) input.value = picked;
    } catch (error) {
      showError(String(error));
    }
    input.focus();
  }

  function buildField(utility, field) {
    const id = `field-${field.id}`;
    const common = { id, name: field.id };
    const kind = field.kind.type;
    const hasDefault = field.default !== null && field.default !== undefined;
    let control;
    let wrapper = null;

    switch (kind) {
      case 'folder': {
        control = h('input', {
          ...common,
          type: 'text',
          placeholder: field.placeholder || t('Chemin du dossier', 'Folder path'),
          required: field.required,
          spellcheck: 'false',
        });
        control.value = readFolders()[folderKey(utility, field)] || (hasDefault ? field.default : '');
        const browse = h('button', {
          type: 'button',
          class: 'btn',
          'aria-describedby': id,
          onclick: () => browseFolder(control),
          text: t('Parcourir…', 'Browse…'),
        });
        wrapper = h('div', { class: 'field-row' }, control, browse);
        break;
      }
      case 'file': {
        control = h('input', {
          ...common,
          type: 'text',
          placeholder: field.placeholder || t('Chemin du fichier', 'File path'),
          required: field.required,
          spellcheck: 'false',
        });
        const browse = h('button', {
          type: 'button',
          class: 'btn',
          'aria-describedby': id,
          onclick: () => browseFolder(control, false),
          text: t('Parcourir…', 'Browse…'),
        });
        wrapper = h('div', { class: 'field-row' }, control, browse);
        break;
      }
      case 'secret':
        // Saisie masquée, sans aide du navigateur (pas de mémorisation ni de correction orthographique).
        control = h('input', {
          ...common,
          type: 'password',
          autocomplete: 'off',
          spellcheck: 'false',
          placeholder: field.placeholder,
          required: field.required,
        });
        break;
      case 'text_area':
        control = h('textarea', {
          ...common,
          rows: 8,
          placeholder: field.placeholder,
          required: field.required,
        });
        if (hasDefault) control.value = field.default;
        break;
      case 'number':
        control = h('input', {
          ...common,
          type: 'number',
          step: 'any',
          min: field.kind.min,
          max: field.kind.max,
          placeholder: field.placeholder,
          required: field.required,
        });
        if (hasDefault) control.value = field.default;
        break;
      case 'select':
        control = h(
          'select',
          common,
          ...field.kind.options.map((option) => h('option', { value: option.value, text: option.label })),
        );
        if (hasDefault) control.value = field.default;
        break;
      case 'checkbox':
        control = h('input', { ...common, type: 'checkbox' });
        control.checked = Boolean(field.default);
        break;
      default:
        control = h('input', {
          ...common,
          type: 'text',
          placeholder: field.placeholder,
          required: field.required,
        });
        if (hasDefault) control.value = field.default;
    }

    if (kind === 'checkbox') {
      return h('div', { class: 'field field-check' }, control, h('label', { for: id, text: field.label }));
    }

    const label = h('label', { for: id, text: field.label });
    if (!field.required) label.append(' ', h('span', { class: 'field-hint', text: t('facultatif', 'optional') }));
    if (field.action) {
      // Bouton propre à l'utilitaire (ex. « Ajouter mes réseaux ») : il remplit le champ.
      const note = h('p', { class: 'field-note', id: `${id}-note`, role: 'status' });
      const button = h('button', {
        type: 'button',
        class: 'btn',
        'aria-describedby': `${id}-note`,
        onclick: () => runFieldAction(utility, field, control, button, note),
        text: field.action.label,
      });
      return h('div', { class: 'field' }, label, h('div', { class: 'field-row' }, control, button), note);
    }
    return h('div', { class: 'field' }, label, wrapper || control);
  }

  async function runFieldAction(utility, field, control, button, note) {
    if (!invoke) return;
    button.disabled = true;
    note.classList.remove('is-error');
    try {
      const outcome = await invoke('field_action', {
        id: utility.id,
        action: field.action.id,
        input: readValues(utility),
      });
      control.value = outcome.value;
      note.textContent = outcome.message;
      announce(outcome.message);
    } catch (error) {
      note.classList.add('is-error');
      note.textContent = String(error);
      announce(String(error));
    }
    button.disabled = false;
    control.focus();
  }

  function readValues(utility) {
    const values = {};
    for (const field of utility.fields) {
      const control = els.form.elements[field.id];
      switch (field.kind.type) {
        case 'checkbox':
          values[field.id] = control.checked;
          break;
        case 'number':
          values[field.id] = control.value === '' ? null : Number(control.value);
          break;
        default:
          values[field.id] = control.value;
      }
    }
    return values;
  }

  /** Garde en mémoire ce qui est saisi, pour le retrouver au retour sur l'utilitaire. */
  function saveValues() {
    const utility = current();
    if (utility && els.form.elements[utility.fields[0]?.id]) {
      const values = readValues(utility);
      // Un champ confidentiel n'est jamais gardé en mémoire d'une page à l'autre.
      for (const field of utility.fields) if (field.kind.type === 'secret') delete values[field.id];
      sessionOf(utility.id).values = values;
    }
  }

  function restoreValues(utility) {
    const saved = sessionOf(utility.id).values;
    if (saved) applyValues(utility, saved);
  }

  /** Remplit le formulaire avec des valeurs enregistrées ; les champs absents ou invalides restent inchangés. */
  function applyValues(utility, saved) {
    for (const field of utility.fields) {
      const control = els.form.elements[field.id];
      if (!control || !(field.id in saved) || field.kind.type === 'secret') continue;
      const value = saved[field.id];
      if (field.kind.type === 'checkbox') control.checked = Boolean(value);
      else if (control.tagName === 'SELECT' && ![...control.options].some((o) => o.value === String(value))) continue;
      else control.value = value === null || value === undefined ? '' : value;
    }
  }

  /* ---------- Favoris et profils ---------- */

  /** Étoile de l'en-tête : reflète l'état favori de l'outil affiché. */
  function syncFavorite(utility) {
    const on = window.MultitoolProfiles.isFavorite(utility.id);
    els.favorite.setAttribute('aria-pressed', String(on));
    const label = on ? t('Retirer cet outil des favoris', 'Remove this tool from favorites') : t('Ajouter cet outil aux favoris', 'Add this tool to favorites');
    els.favorite.setAttribute('aria-label', label);
    els.favorite.title = label;
  }

  function onFavorite() {
    const utility = current();
    if (!utility) return;
    const on = window.MultitoolProfiles.toggleFavorite(utility.id);
    syncFavorite(utility);
    renderNav();
    announce(on ? t(`${utility.name} ajouté aux favoris.`, `${utility.name} added to favorites.`) : t(`${utility.name} retiré des favoris.`, `${utility.name} removed from favorites.`));
  }

  /** Liste déroulante des profils de l'outil affiché ; masquée pour un outil sans champ à régler. */
  function renderProfileBar(utility, selected = '') {
    const settable = utility.fields.some((field) => field.kind.type !== 'secret');
    els.profileBar.hidden = !settable;
    if (!settable) return;
    const profiles = window.MultitoolProfiles.list(utility.id);
    els.profileSelect.replaceChildren(
      h('option', { value: '', text: profiles.length ? t('Réglages actuels', 'Current settings') : t('Aucun profil enregistré', 'No saved profile') }),
      ...profiles.map((p) => h('option', { value: p.name, text: p.name })),
    );
    els.profileSelect.value = profiles.some((p) => p.name === selected) ? selected : '';
    els.profileDelete.hidden = !els.profileSelect.value;
  }

  function onProfileChange() {
    const utility = current();
    if (!utility) return;
    const profile = window.MultitoolProfiles.list(utility.id).find((p) => p.name === els.profileSelect.value);
    els.profileDelete.hidden = !profile;
    if (!profile) return;
    applyValues(utility, profile.values);
    saveValues();
    announce(t(`Profil « ${profile.name} » appliqué.`, `Profile “${profile.name}” applied.`));
  }

  async function onProfileSave() {
    const utility = current();
    if (!utility) return;
    const api = window.MultitoolProfiles;
    const name = await promptDialog({
      title: t('Enregistrer ces réglages', 'Save these settings'),
      label: t('Nom du profil', 'Profile name'),
      value: els.profileSelect.value,
      maxLength: api.MAX_NAME,
      hint: (typed) => (api.exists(utility.id, typed) ? t('Un profil de ce nom existe : il sera remplacé.', 'A profile with this name exists: it will be replaced.') : ''),
    });
    if (name === null) return;
    const saved = api.save(utility.id, name, utility.fields, readValues(utility));
    if (!saved) {
      showBanner(t(`Profil non enregistré : donnez-lui un nom (${api.MAX_NAME} caractères au plus) et gardez moins de ${api.MAX_PROFILES} profils par outil.`, `Profile not saved: give it a name (at most ${api.MAX_NAME} characters) and keep fewer than ${api.MAX_PROFILES} profiles per tool.`));
      return;
    }
    renderProfileBar(utility, saved);
    announce(t(`Profil « ${saved} » enregistré.`, `Profile “${saved}” saved.`));
  }

  async function onProfileDelete() {
    const utility = current();
    const name = els.profileSelect.value;
    if (!utility || !name) return;
    if (!(await confirmDialog(t(`Supprimer le profil « ${name} » ? Les réglages actuels du formulaire ne changent pas.`, `Delete the profile “${name}”? The form's current settings do not change.`), true))) return;
    window.MultitoolProfiles.remove(utility.id, name);
    renderProfileBar(utility);
    announce(t(`Profil « ${name} » supprimé.`, `Profile “${name}” deleted.`));
  }

  /** Boîte de saisie d'un nom (accessible, aux couleurs du thème) : renvoie le texte, ou null si annulée. */
  function promptDialog({ title, label, value = '', maxLength = 40, hint = () => '' }) {
    return new Promise((resolve) => {
      const dialog = h('dialog', { class: 'confirm-dialog', 'aria-labelledby': 'prompt-title' });
      const input = h('input', { type: 'text', id: 'prompt-input', class: 'prompt-input', maxlength: String(maxLength), value, autocomplete: 'off' });
      const note = h('p', { class: 'prompt-hint', 'aria-live': 'polite' });
      const finish = (answer) => {
        dialog.close();
        dialog.remove();
        resolve(answer);
      };
      const refresh = () => {
        note.textContent = hint(input.value);
      };
      input.addEventListener('input', refresh);
      const form = h(
        'form',
        { onsubmit: (event) => { event.preventDefault(); finish(input.value.trim() ? input.value : null); } },
        h('h3', { id: 'prompt-title', text: title }),
        h('label', { for: 'prompt-input', text: label, class: 'sr-only' }),
        input,
        note,
        h(
          'div',
          { class: 'confirm-buttons' },
          h('button', { type: 'button', class: 'btn', id: 'prompt-no', text: t('Annuler', 'Cancel'), onclick: () => finish(null) }),
          h('button', { type: 'submit', class: 'btn btn-primary', id: 'prompt-yes', text: t('Enregistrer', 'Save') }),
        ),
      );
      dialog.append(form);
      dialog.addEventListener('cancel', (event) => {
        event.preventDefault();
        finish(null);
      });
      document.body.append(dialog);
      dialog.showModal();
      refresh();
      input.focus();
      input.select();
    });
  }

  /**
   * Boîte de saisie de mots de passe. `fields` : libellés des champs. `onSubmit(valeurs)` fait le travail et renvoie un message
   * d'erreur (la boîte reste ouverte) ou rien (la boîte se ferme : 'ok'). `extra` ajoute un bouton { label, danger } : 'extra'.
   * Annuler ou Échap : null.
   */
  function passwordDialog({ title, intro = '', fields, hint = '', submit, cancel = t('Annuler', 'Cancel'), extra = null, onSubmit }) {
    return new Promise((resolve) => {
      const dialog = h('dialog', { class: 'confirm-dialog', 'aria-labelledby': 'password-title' });
      const inputs = fields.map((_, index) => h('input', { type: 'password', class: 'prompt-input', id: `password-${index}`, autocomplete: 'off', spellcheck: 'false' }));
      const note = h('p', { class: 'prompt-hint', role: 'alert' });
      let busy = false;
      const finish = (answer) => {
        dialog.close();
        dialog.remove();
        resolve(answer);
      };
      const yes = h('button', { type: 'submit', class: 'btn btn-primary', id: 'password-yes', text: submit });
      const no = h('button', { type: 'button', class: 'btn', id: 'password-no', text: cancel, onclick: () => finish(null) });
      const more = extra ? h('button', { type: 'button', class: extra.danger ? 'btn btn-danger' : 'btn', id: 'password-extra', text: extra.label, onclick: () => finish('extra') }) : null;
      const setBusy = (value) => {
        busy = value;
        for (const control of [yes, no, more, ...inputs]) if (control) control.disabled = value;
      };
      const form = h(
        'form',
        {
          onsubmit: async (event) => {
            event.preventDefault();
            if (busy) return;
            setBusy(true);
            note.textContent = t('Vérification…', 'Checking…');
            let problem = null;
            try {
              problem = await onSubmit(inputs.map((input) => input.value));
            } catch (error) {
              problem = t(`Opération impossible : ${(error && error.message) || error}`, `Operation failed: ${(error && error.message) || error}`);
            }
            if (problem) {
              setBusy(false);
              note.textContent = problem;
              inputs[0].focus();
              inputs[0].select();
              return;
            }
            finish('ok');
          },
        },
        h('h3', { id: 'password-title', text: title }),
        intro ? h('p', { text: intro }) : null,
        ...fields.flatMap((label, index) => [h('label', { for: `password-${index}`, class: 'password-label', text: label }), inputs[index]]),
        hint ? h('p', { class: 'confirm-hint', text: hint }) : null,
        note,
        h('div', { class: 'confirm-buttons' }, more, no, yes),
      );
      dialog.append(form);
      dialog.addEventListener('cancel', (event) => {
        event.preventDefault();
        if (!busy) finish(null);
      });
      document.body.append(dialog);
      dialog.showModal();
      inputs[0].focus();
    });
  }

  /* ---------- Historique conservé : réglages, chiffrement ---------- */

  const historyApi = window.MultitoolHistory;
  let closeSettings = () => {};

  /** Phrase lisible pour une erreur du module d'historique. */
  function historyProblem(error) {
    const code = (error && error.message) || String(error);
    if (code === 'wrong-password') return t('Mot de passe incorrect.', 'Wrong password.');
    if (code === 'short-password') return t(`Le mot de passe doit faire ${historyApi.status().minPassword} caractères au moins.`, `The password must be at least ${historyApi.status().minPassword} characters long.`);
    if (code === 'locked') return t('L’historique est verrouillé : saisissez d’abord le mot de passe.', 'The history is locked: enter the password first.');
    if (code === 'unsupported') return t('Le chiffrement n’est pas disponible dans cette fenêtre.', 'Encryption is not available in this window.');
    return t(`Opération impossible : ${code}`, `Operation failed: ${code}`);
  }

  /** Après un déverrouillage : les outils déjà ouverts reprennent leurs relevés conservés. */
  function reloadSessionHistories() {
    for (const [id, session] of state.sessions) {
      session.history = session.history.filter((entry) => !entry.restored).concat(historyApi.load(id)).slice(0, HISTORY_LIMIT);
    }
    if (current()) renderHistoryMenu(sessionOf(state.selectedId));
    window.MultitoolDashboard.refresh();
  }

  /** Après un effacement : les relevés venus d'un lancement précédent disparaissent de l'écran (ceux de la session restent). */
  function forgetRestoredHistory() {
    for (const session of state.sessions.values()) {
      session.history = session.history.filter((entry) => !entry.restored);
      if (session.shown && session.shown.restored) session.shown = null;
    }
    const utility = current();
    if (utility) renderSession(utility);
    window.MultitoolDashboard.refresh();
  }

  function syncHistorySettings() {
    const status = historyApi.status();
    els.historyMode.value = status.mode;
    els.historyMode.querySelector('option[value="encrypted"]').disabled = !status.canEncrypt && status.mode !== 'encrypted';
    let note;
    if (status.mode === 'plain') note = t('Les 5 derniers résultats de chaque outil sont gardés, lisibles, dans le stockage local de l’application.', 'The last 5 results of each tool are kept, readable, in the application\'s local storage.');
    else if (status.mode === 'off') note = t('Rien n’est conservé : les résultats ne durent que jusqu’à la fermeture de l’application.', 'Nothing is kept: results only last until the application is closed.');
    else if (status.locked) note = t('Verrouillé : saisissez le mot de passe pour retrouver les résultats chiffrés. Tant qu’il est verrouillé, rien n’est conservé.', 'Locked: enter the password to get the encrypted results back. While it is locked, nothing is kept.');
    else note = t('Les résultats conservés sont chiffrés (AES-256). Le mot de passe n’est enregistré nulle part : s’il est oublié, ils sont perdus.', 'Kept results are encrypted (AES-256). The password is stored nowhere: if it is forgotten, they are lost.');
    if (!status.canEncrypt) note += t(' Le chiffrement n’est pas disponible dans cette fenêtre.', ' Encryption is not available in this window.');
    els.historyStatus.textContent = note;
    els.historyUnlock.hidden = !(status.mode === 'encrypted' && status.locked);
    els.historyPassword.hidden = !(status.mode === 'encrypted' && !status.locked);
  }

  /** Demande le mot de passe ; renvoie vrai si l'historique est lisible ensuite. */
  async function unlockHistory({ atLaunch = false } = {}) {
    for (;;) {
      if (!historyApi.status().locked) return true;
      const answer = await passwordDialog({
        title: t('Historique chiffré', 'Encrypted history'),
        intro: t('Saisissez le mot de passe pour retrouver vos derniers résultats.', 'Enter the password to get your latest results back.'),
        fields: [t('Mot de passe', 'Password')],
        submit: t('Déverrouiller', 'Unlock'),
        cancel: atLaunch ? t('Continuer sans l’historique', 'Continue without the history') : t('Annuler', 'Cancel'),
        extra: { label: t('Mot de passe oublié…', 'Forgot the password…'), danger: true },
        onSubmit: async ([password]) => {
          try {
            await historyApi.unlock(password);
          } catch (error) {
            return historyProblem(error);
          }
          return null;
        },
      });
      if (answer === 'ok') {
        reloadSessionHistories();
        syncHistorySettings();
        announce(t('Historique déverrouillé.', 'History unlocked.'));
        return true;
      }
      if (answer !== 'extra') return false;
      if (await confirmDialog(t('Les résultats chiffrés seront effacés définitivement (sans le mot de passe, ils ne peuvent pas être lus). L’historique repartira de zéro, sans mot de passe.', 'The encrypted results will be permanently deleted (without the password they cannot be read). The history will start again from zero, without a password.'), true)) {
        await historyApi.clear();
        forgetRestoredHistory();
        syncHistorySettings();
        announce(t('Historique chiffré effacé.', 'Encrypted history deleted.'));
        return true;
      }
    }
  }

  async function enableHistoryEncryption() {
    const { minPassword } = historyApi.status();
    return passwordDialog({
      title: t('Chiffrer l’historique', 'Encrypt the history'),
      intro: t('Choisissez un mot de passe. Il sera demandé à chaque lancement pour relire les résultats conservés.', 'Choose a password. It will be asked at each launch to read the kept results again.'),
      fields: [t('Mot de passe', 'Password'), t('Confirmer le mot de passe', 'Confirm the password')],
      hint: t(`Au moins ${minPassword} caractères. Il n’est enregistré nulle part : s’il est oublié, l’historique chiffré ne peut pas être récupéré, seulement effacé.`, `At least ${minPassword} characters. It is stored nowhere: if it is forgotten, the encrypted history cannot be recovered, only deleted.`),
      submit: t('Chiffrer', 'Encrypt'),
      onSubmit: async ([password, again]) => {
        if (password !== again) return t('Les deux mots de passe sont différents.', 'The two passwords differ.');
        try {
          await historyApi.setMode('encrypted', password);
        } catch (error) {
          return historyProblem(error);
        }
        return null;
      },
    });
  }

  async function onHistoryMode() {
    const wanted = els.historyMode.value;
    const status = historyApi.status();
    closeSettings();
    try {
      if (wanted === status.mode) return;
      if (status.locked) {
        await confirmDialog(t('L’historique chiffré est verrouillé. Déverrouillez-le d’abord (ou effacez-le si le mot de passe est oublié) avant de changer de mode.', 'The encrypted history is locked. Unlock it first (or delete it if the password is forgotten) before changing mode.'), false);
        return;
      }
      if (wanted === 'encrypted') {
        if (await enableHistoryEncryption()) announce(t('Historique chiffré.', 'Encrypted history.'));
      } else if (wanted === 'off') {
        if (!(await confirmDialog(t('Les résultats conservés seront effacés et plus rien ne sera gardé d’un lancement à l’autre.', 'The kept results will be deleted and nothing will be kept from one launch to the next.'), true))) return;
        await historyApi.setMode('off');
        forgetRestoredHistory();
        announce(t('Historique désactivé.', 'History turned off.'));
      } else if (status.mode === 'encrypted') {
        if (!(await confirmDialog(t('Les résultats conservés seront réécrits en clair : le mot de passe ne sera plus demandé.', 'The kept results will be rewritten in plain text: the password will no longer be asked.'), true))) return;
        await historyApi.setMode('plain');
        announce(t('Historique en clair.', 'Plain-text history.'));
      } else {
        await historyApi.setMode('plain');
        announce(t('Historique conservé.', 'History kept.'));
      }
    } catch (error) {
      showBanner(historyProblem(error));
    } finally {
      syncHistorySettings();
    }
  }

  async function onHistoryPassword() {
    closeSettings();
    const { minPassword } = historyApi.status();
    const answer = await passwordDialog({
      title: t('Changer le mot de passe', 'Change the password'),
      fields: [t('Mot de passe actuel', 'Current password'), t('Nouveau mot de passe', 'New password'), t('Confirmer le nouveau mot de passe', 'Confirm the new password')],
      hint: t(`Au moins ${minPassword} caractères. Les résultats conservés sont rechiffrés avec le nouveau.`, `At least ${minPassword} characters. The kept results are re-encrypted with the new one.`),
      submit: t('Changer', 'Change'),
      onSubmit: async ([old, password, again]) => {
        if (password !== again) return t('Les deux nouveaux mots de passe sont différents.', 'The two new passwords differ.');
        try {
          await historyApi.changePassword(old, password);
        } catch (error) {
          return historyProblem(error);
        }
        return null;
      },
    });
    if (answer === 'ok') announce(t('Mot de passe changé.', 'Password changed.'));
  }

  async function onHistoryClear() {
    closeSettings();
    const locked = historyApi.status().locked;
    const message = locked
      ? t('Les résultats chiffrés seront effacés définitivement et l’historique repartira de zéro, sans mot de passe.', 'The encrypted results will be permanently deleted and the history will start again from zero, without a password.')
      : t('Tous les résultats conservés, de tous les outils, seront effacés. Ceux de cette session restent affichés jusqu’à la fermeture de l’application.', 'All kept results, for every tool, will be deleted. Those of this session stay displayed until the application is closed.');
    if (!(await confirmDialog(message, true))) return;
    try {
      await historyApi.clear();
      forgetRestoredHistory();
      announce(t('Historique effacé.', 'History cleared.'));
    } catch (error) {
      showBanner(historyProblem(error));
    }
    syncHistorySettings();
  }

  /** Affiche ce que l'utilitaire sélectionné a en mémoire : avancement, erreur, ou dernier résultat. */
  function renderSession(utility) {
    const session = sessionOf(utility.id);
    renderHistoryMenu(session);
    if (utility.live && window.MultitoolLive.get(utility.id)) {
      showLive(utility);
      return;
    }
    if (state.running && state.runningId === utility.id && session.progress) showProgress(session.progress);
    else if (state.running && state.runningId === utility.id) showProgress({ fraction: null, message: '' });
    else if (session.error) showError(session.error);
    else if (session.shown) showOutput(session.shown.output, session.shown, { silent: true });
    else resetReadout();
  }

  /** « 18/12 » devant l'heure quand le relevé n'est pas d'aujourd'hui. */
  const dayLabel = (at) => (at.toDateString() === new Date().toDateString() ? '' : `${at.toLocaleDateString(I18N.locale, { day: '2-digit', month: '2-digit' })} `);
  const timeLabel = (at) => at.toLocaleTimeString(I18N.locale, { hour: '2-digit', minute: '2-digit', second: '2-digit' });

  function renderHistoryMenu(session) {
    const entries = session.history;
    els.history.hidden = entries.length < 2;
    els.history.replaceChildren(
      ...entries.map((entry, index) =>
        h('option', {
          value: String(index),
          text: `${index === 0 ? 'Dernier : ' : ''}${dayLabel(entry.at)}${timeLabel(entry.at)}${entry.params[0] ? ` : ${entry.params[0].split(' : ').pop()}` : ''}`,
        }),
      ),
    );
    const at = session.shown ? entries.indexOf(session.shown) : -1;
    els.history.value = String(Math.max(at, 0));
  }

  function onHistoryChange() {
    const utility = current();
    if (!utility) return;
    const session = sessionOf(utility.id);
    const entry = session.history[Number(els.history.value)];
    if (!entry) return;
    session.shown = entry;
    session.error = null;
    if (!state.running || state.runningId !== utility.id) showOutput(entry.output, entry);
  }

  /** Écran d'accueil : le tableau de bord (état de la machine, alertes, derniers résultats). */
  function showHome({ focus = true } = {}) {
    saveValues();
    const leaving = state.selectedId && window.MultitoolLive.get(state.selectedId);
    if (leaving) leaving.detach();
    state.selectedId = null;
    els.panel.hidden = true;
    els.empty.hidden = false;
    window.MultitoolWatch.hide();
    els.watchLink.removeAttribute('aria-current');
    els.homeLink.setAttribute('aria-current', 'true');
    renderNav();
    window.MultitoolDashboard.show();
    if (focus) els.main.focus();
  }

  /** Vue des surveillances : liste, alertes récentes, réglage de l'arrière-plan. */
  function showWatches({ focus = true } = {}) {
    saveValues();
    const leaving = state.selectedId && window.MultitoolLive.get(state.selectedId);
    if (leaving) leaving.detach();
    state.selectedId = null;
    els.panel.hidden = true;
    els.empty.hidden = true;
    window.MultitoolDashboard.hide();
    els.homeLink.removeAttribute('aria-current');
    els.watchLink.setAttribute('aria-current', 'true');
    renderNav();
    window.MultitoolWatch.show();
    if (focus) els.main.focus();
  }

  /** Bouton « Surveiller… » : propose de relancer l'outil, avec les réglages du formulaire, à intervalle régulier. */
  async function onWatchAdd() {
    const utility = current();
    if (!utility || !utility.watchable) return;
    const values = readValues(utility);
    const last = sessionOf(utility.id).history[0];
    const hasGrid = last ? Boolean(last.output && last.output.grid) : undefined;
    await window.MultitoolWatch.openAdd(utility, values, describeParams(utility, values).join(' · '), hasGrid);
  }

  /** Message qui s'efface tout seul (alerte d'une surveillance, confirmation). */
  let bannerTimer = null;
  function notifyBanner(message) {
    showBanner(message);
    window.clearTimeout(bannerTimer);
    bannerTimer = window.setTimeout(() => {
      if (els.banner.textContent === message) els.banner.hidden = true;
    }, 20000);
  }

  /** Dernier résultat de chaque outil lancé pendant cette session, le plus récent en premier. */
  function latestResults() {
    const list = [];
    for (const [id, session] of state.sessions) {
      const entry = session.history[0];
      if (entry) list.push({ id, name: entry.name, at: entry.at, output: entry.output, restored: Boolean(entry.restored) });
    }
    return list.sort((a, b) => b.at - a.at);
  }

  function selectUtility(id, { focus = true } = {}) {
    const utility = state.utilities.find((u) => u.id === id);
    if (!utility) return;
    window.MultitoolDashboard.hide();
    window.MultitoolWatch.hide();
    els.homeLink.removeAttribute('aria-current');
    els.watchLink.removeAttribute('aria-current');
    saveValues();
    const leaving = state.selectedId && window.MultitoolLive.get(state.selectedId);
    if (leaving && state.selectedId !== id) leaving.detach();
    state.selectedId = id;
    revealCategory(utility.category);
    renderNav();

    els.empty.hidden = true;
    els.panel.hidden = false;
    els.category.textContent = utility.category;
    els.title.textContent = utility.name;
    els.description.textContent = utility.description;
    els.fields.replaceChildren(...utility.fields.map((field) => buildField(utility, field)));
    restoreValues(utility);
    renderProfileBar(utility);
    syncFavorite(utility);
    renderSession(utility);
    syncRunButton();
    els.watchAdd.hidden = !utility.watchable || !invoke;

    if (focus) {
      const first = els.form.querySelector('input, textarea, select');
      (first || els.run).focus();
    }
  }

  /* ---------- Afficheur de résultat ---------- */

  function setCopyVisible(visible) {
    window.clearTimeout(state.copyTimer);
    window.clearTimeout(state.pdfTimer);
    els.pdf.textContent = PDF_LABEL;
    els.copy.hidden = !visible;
    els.pdf.hidden = !visible;
    els.csv.hidden = !visible;
    els.json.hidden = !visible;
    els.svg.hidden = !(visible && state.lastOutput && state.lastOutput.matrix);
    // Fichier propre à l'outil (XML Nmap…) : le bouton porte le libellé choisi par l'outil.
    const file = visible && state.lastOutput && state.lastOutput.download;
    els.download.hidden = !file;
    if (file) els.download.textContent = file.label;
    if (!visible) els.compare.hidden = true;
    els.copy.textContent = COPY_LABEL;
  }

  function resetReadout() {
    state.lastText = '';
    els.readoutTitle.textContent = t('Résultat', 'Result');
    els.readout.classList.remove('is-error');
    els.readout.closest('.workspace')?.classList.remove('has-grid');
    els.readoutBody.replaceChildren(h('p', { class: 'readout-idle', text: t('Le résultat s’affichera ici.', 'The result will appear here.') }));
    setCopyVisible(false);
  }

  /** Barre d'avancement : créée au premier message de progression, mise à jour ensuite. */
  function showProgress(update) {
    let shell = els.readoutBody.querySelector('.progress');
    if (!shell) {
      shell = h(
        'div',
        { class: 'progress' },
        h('p', { class: 'progress-percent', 'aria-hidden': 'true' }),
        h(
          'div',
          { class: 'progress-track', role: 'progressbar', 'aria-label': t('Avancement', 'Progress'), 'aria-valuemin': '0', 'aria-valuemax': '100' },
          h('div', { class: 'progress-fill' }),
        ),
        h('p', { class: 'progress-text' }),
      );
      state.lastText = '';
      els.readoutTitle.textContent = t('Progression', 'Progress');
      els.readout.classList.remove('is-error');
      els.readoutBody.replaceChildren(shell);
      setCopyVisible(false);
    }

    const track = shell.querySelector('.progress-track');
    const fill = shell.querySelector('.progress-fill');
    const known = typeof update.fraction === 'number';

    if (known) {
      const percent = Math.round(Math.min(1, Math.max(0, update.fraction)) * 100);
      fill.style.width = `${percent}%`;
      track.classList.remove('is-indeterminate');
      track.setAttribute('aria-valuenow', String(percent));
      shell.querySelector('.progress-percent').replaceChildren(String(percent), h('span', { class: 'progress-unit', text: ' %' }));
      track.setAttribute('aria-valuetext', update.message ? `${percent} %, ${update.message}` : `${percent} %`);
    } else {
      fill.style.width = '';
      track.classList.add('is-indeterminate');
      track.removeAttribute('aria-valuenow');
      shell.querySelector('.progress-percent').replaceChildren(h('span', { class: 'progress-unit', text: t('En cours', 'Running') }));
      track.setAttribute('aria-valuetext', update.message || t('En cours', 'Running'));
    }
    shell.querySelector('.progress-text').textContent = update.message || '';
  }

  /** Étapes localisées d'un tableau de traceroute (colonnes « Saut » et « Position »), dans l'ordre des sauts. */
  function routeOf(grid) {
    if (!grid || !window.MultitoolGeoMap) return [];
    const hop = grid.columns.findIndex((c) => c === 'Saut' || c === 'Hop');
    const where = grid.columns.findIndex((c) => c === 'Position');
    if (hop < 0 || where < 0) return [];
    const steps = [];
    for (const row of grid.rows) {
      const point = window.MultitoolGeoMap.parseCoordinates(row[where]);
      if (point) steps.push({ ...point, label: t(`Saut ${row[hop]}`, `Hop ${row[hop]}`) });
    }
    return steps;
  }

  /** Construit les éléments d'un résultat (et son texte copiable) sans toucher à l'écran. */
  function buildOutput(output) {
    const parts = [];
    const nodes = [];

    const position = output.table && window.MultitoolGeoMap
      ? window.MultitoolGeoMap.parseCoordinates((output.table.find((entry) => entry.label === 'Coordonnées' || entry.label === 'Coordinates') || {}).value)
      : null;
    if (position) {
      const place = (output.table.find((entry) => entry.label === 'Ville (approximative)' || entry.label === 'City (approximate)') || {}).value || '';
      const caption = t(`Carte du monde : position approximative${place ? ` près de ${place}` : ''}`, `World map: approximate position${place ? ` near ${place}` : ''}`);
      const figure = h('figure', { class: 'geomap' }, h('figcaption', { class: 'geomap-caption', text: t('Position approximative de la connexion', 'Approximate position of the connection') }));
      figure.append(window.MultitoolGeoMap.build(position, caption));
      nodes.push(figure);
    }
    // Traceroute : un tableau « Saut / Position » devient un trajet sur la carte.
    const route = routeOf(output.grid);
    if (route.length && window.MultitoolGeoMap) {
      const figure = h('figure', { class: 'geomap' }, h('figcaption', { class: 'geomap-caption', text: t('Trajet approximatif (position des routeurs d\'après leur adresse)', 'Approximate path (routers\' position from their address)') }));
      figure.append(window.MultitoolGeoMap.build(route[0], t(`Carte du monde : trajet en ${route.length} étapes localisées`, `World map: path in ${route.length} located steps`), route));
      nodes.push(figure);
    }
    if (output.matrix && output.matrix.rows.length) nodes.push(matrixFigure(output.matrix));
    if (output.treemap && output.treemap.nodes.length && window.MultitoolTreemap) nodes.push(treemapFigure(output));
    if (output.table && output.table.length) {
      nodes.push(
        h(
          'dl',
          { class: 'readout-table' },
          ...output.table.map((entry) =>
            h(
              'div',
              // Une valeur longue (chemin, titre) passe sous son libellé au lieu de le recouvrir.
              { class: entry.value.length > 14 ? 'row is-long' : 'row' },
              h('dt', { text: entry.label }),
              h('dd', {}, ...linkable(entry.value)),
            ),
          ),
        ),
      );
      parts.push(output.table.map((entry) => `${entry.label} : ${entry.value}`).join('\n'));
    }
    const grid = output.grid;
    if (grid && grid.columns.length && grid.rows.length) {
      nodes.push(
        h(
          'div',
          // Zone focusable : le défilement horizontal doit rester utilisable au clavier.
          { class: 'readout-grid', tabindex: '0', role: 'region', 'aria-label': t('Tableau des résultats', 'Results table') },
          h(
            'table',
            {},
            tableCaption(grid.rows.length, grid.columns.length),
            h('thead', {}, h('tr', {}, ...grid.columns.map((name) => h('th', { scope: 'col', text: name })))),
            h(
              'tbody',
              {},
              ...grid.rows.map((row) => h('tr', {}, ...row.map((cell) => h('td', cell.length > 48 ? { class: 'wrap' } : {}, ...linkable(cell))))),
            ),
          ),
        ),
      );
      // Copie séparée par des tabulations : se colle proprement dans un tableur.
      parts.push([grid.columns, ...grid.rows].map((row) => row.join('\t')).join('\n'));
    }
    if (output.selection) {
      nodes.push(buildSelection(output.selection));
      const { columns, rows } = output.selection;
      parts.push([columns, ...rows.map((row) => row.cells)].map((row) => row.join('\t')).join('\n'));
    }
    if (output.text) {
      nodes.push(h('pre', { class: 'readout-text', text: output.text }));
      parts.push(output.text);
    }
    if (!nodes.length) nodes.push(h('p', { class: 'readout-idle', text: t('Aucun résultat à afficher.', 'No result to display.') }));
    return { nodes, parts };
  }

  /* ---------- « Envoyer vers… » ---------- */

  let linkMenu = null;

  function closeLinkMenu({ restore = true } = {}) {
    if (!linkMenu) return;
    const { menu, anchor } = linkMenu;
    menu.remove();
    anchor.setAttribute('aria-expanded', 'false');
    linkMenu = null;
    if (restore) anchor.focus();
  }

  /** Remplit un champ du formulaire de l'outil qui vient de s'ouvrir (sans lancer l'outil). */
  function sendTo(target) {
    selectUtility(target.tool, { focus: false });
    const input = document.getElementById(`field-${target.field}`);
    if (input) {
      input.value = target.value;
      input.dispatchEvent(new Event('input', { bubbles: true }));
      input.focus();
    }
    announce(t(`${current() ? current().name : 'Outil'} ouvert avec « ${target.value} ». Lancez l'outil quand vous êtes prêt.`, `${current() ? current().name : 'Tool'} opened with “${target.value}”. Run the tool when you are ready.`));
  }

  function openLinkMenu(anchor, targets) {
    closeLinkMenu({ restore: false });
    const menu = h(
      'div',
      { class: 'link-menu', role: 'menu', 'aria-label': t('Envoyer vers un autre outil', 'Send to another tool') },
      ...targets.map((t) => h('button', { type: 'button', role: 'menuitem', class: 'link-menu-item', text: t.label, onclick: () => { closeLinkMenu({ restore: false }); sendTo(t); } })),
    );
    document.body.append(menu);
    const box = anchor.getBoundingClientRect();
    const left = Math.min(box.left, window.innerWidth - menu.offsetWidth - 12);
    const top = box.bottom + menu.offsetHeight + 8 > window.innerHeight ? Math.max(8, box.top - menu.offsetHeight - 4) : box.bottom + 4;
    menu.style.left = `${Math.max(8, left)}px`;
    menu.style.top = `${top}px`;
    anchor.setAttribute('aria-expanded', 'true');
    linkMenu = { menu, anchor };
    menu.querySelector('button').focus();
  }

  /** Texte d'une cellule, suivi d'un petit bouton « Envoyer vers… » quand c'est une adresse IP, un domaine ou une MAC. */
  function linkable(text) {
    const nodes = [text];
    const id = state.selectedId;
    const targets = window.MultitoolLinks.targetsFor(text, state.utilities, id);
    if (targets.length) {
      const button = h('button', {
        type: 'button',
        class: 'link-button',
        'aria-haspopup': 'menu',
        'aria-expanded': 'false',
        'aria-label': t(`Envoyer ${text} vers un autre outil`, `Send ${text} to another tool`),
        title: t('Envoyer vers un autre outil', 'Send to another tool'),
      });
      button.addEventListener('click', () => openLinkMenu(button, targets));
      nodes.push(button);
    }
    return nodes;
  }

  /** Relevé plus ancien du même outil, avec les mêmes réglages, auquel comparer celui qui est affiché. */
  function comparisonTarget(entry) {
    if (!entry || state.selectedId === null) return null;
    const history = sessionOf(state.selectedId).history;
    const at = history.indexOf(entry);
    if (at < 0) return null;
    const same = JSON.stringify(entry.params);
    return history.slice(at + 1).find((older) => JSON.stringify(older.params) === same) || null;
  }

  function onCompare() {
    const session = sessionOf(state.selectedId);
    session.compare = !session.compare;
    if (session.shown) showOutput(session.shown.output, session.shown, { silent: true });
    announce(session.compare ? t('Comparaison affichée.', 'Comparison shown.') : t('Comparaison masquée.', 'Comparison hidden.'));
  }

  function showOutput(output, entry, { silent = false } = {}) {
    const { nodes, parts } = buildOutput(output);
    // Un outil peut imposer le texte copié (le contenu converti, sans son récapitulatif).
    state.lastText = typeof output.copy === 'string' ? output.copy : parts.join('\n\n');
    state.lastOutput = output;
    state.lastRun = entry || state.lastRun;
    els.readoutTitle.textContent = t('Résultat', 'Result');
    els.readout.classList.remove('is-error');
    // Un tableau à colonnes passe sous le formulaire pour disposer de toute la largeur.
    const workspace = els.readout.closest('.workspace');
    if (workspace) workspace.classList.toggle('has-grid', nodes.some((n) => n.matches('.readout-grid, .readout-selection')));
    const previous = comparisonTarget(entry);
    els.compare.hidden = !previous;
    els.compare.setAttribute('aria-pressed', String(Boolean(previous && sessionOf(state.selectedId).compare)));
    els.compare.textContent = t('Comparer avec le relevé précédent', 'Compare with the previous reading');
    if (previous && sessionOf(state.selectedId).compare) {
      const when = `${dayLabel(previous.at)}${timeLabel(previous.at)}`;
      nodes.unshift(window.MultitoolHistory.render(window.MultitoolHistory.diff(previous.output, output), when));
    }
    els.readoutBody.replaceChildren(...nodes);
    setCopyVisible(Boolean(state.lastText));
    if (!silent) announce(t('Résultat disponible.', 'Result available.'));
  }

  /** Image en modules noirs et blancs (code QR) : toujours sombre sur fond blanc, quel que soit le thème, pour rester lisible par un lecteur. */
  function matrixFigure(matrix) {
    const NS = 'http://www.w3.org/2000/svg';
    const quiet = 4;
    const side = matrix.rows.length + 2 * quiet;
    const svg = document.createElementNS(NS, 'svg');
    svg.setAttribute('viewBox', `0 0 ${side} ${side}`);
    svg.setAttribute('role', 'img');
    svg.setAttribute('aria-label', matrix.caption);
    svg.setAttribute('shape-rendering', 'crispEdges');
    svg.classList.add('qr-image');
    const background = document.createElementNS(NS, 'rect');
    background.setAttribute('width', side);
    background.setAttribute('height', side);
    background.setAttribute('fill', '#fff');
    const path = document.createElementNS(NS, 'path');
    path.setAttribute('fill', '#000');
    let d = '';
    matrix.rows.forEach((row, y) => {
      for (let x = 0; x < row.length; x++) {
        if (row[x] !== '1') continue;
        const start = x;
        while (x < row.length && row[x] === '1') x++;
        d += `M${start + quiet} ${y + quiet}h${x - start}v1h-${x - start}z`;
        x--;
      }
    });
    path.setAttribute('d', d);
    svg.append(background, path);
    return h('figure', { class: 'qr-figure' }, svg);
  }

  /** Carte en rectangles : un clic sur un dossier lance l'action du résultat (ex. « Ouvrir ») sur sa clé. */
  function treemapFigure(output) {
    const { treemap, selection } = output;
    const action = selection && selection.actions.find((entry) => entry.id === treemap.action);
    const utility = current();
    const onOpen = action ? (key) => onResultAction(utility, selection, action, [key]) : null;
    return window.MultitoolTreemap.build(treemap, onOpen);
  }

  /** Légende lue par les lecteurs d'écran (invisible) : « 12 lignes, 5 colonnes ». */
  function tableCaption(rows, columns, selectable = false) {
    const plural = (n, word) => `${n} ${word}${n > 1 ? 's' : ''}`;
    return h('caption', { class: 'sr-only', text: `${plural(rows, 'ligne')}, ${plural(columns, 'colonne')}${selectable ? '. Flèches haut et bas : passer d’une case à cocher à l’autre.' : ''}` });
  }

  /** Flèches haut et bas, début et fin : passer d'une case à cocher à une autre sans repasser par Tab. */
  function arrowBetweenBoxes(event, boxes) {
    if (!['ArrowDown', 'ArrowUp', 'Home', 'End'].includes(event.key) || event.altKey || event.ctrlKey || event.metaKey) return;
    const at = boxes.indexOf(event.target);
    if (at < 0) return;
    const target = { ArrowDown: boxes[at + 1], ArrowUp: boxes[at - 1], Home: boxes[0], End: boxes[boxes.length - 1] }[event.key];
    event.preventDefault();
    if (target) target.focus();
  }

  /** Tableau à cases à cocher et boutons d'action (ex. liste de programmes, restes à supprimer). */
  function buildSelection(selection) {
    const utility = current();
    const status = h('p', { class: 'selection-status', role: 'status' });
    const buttons = [];
    const boxes = [];
    const master = h('input', { type: 'checkbox', 'aria-label': t('Tout cocher ou décocher', 'Select or unselect all') });

    const checkedKeys = () => selection.rows.filter((row) => row.checked).map((row) => row.key);
    const refresh = () => {
      const count = checkedKeys().length;
      status.textContent = selection.rows.length ? t(`${count} sélectionné(s) sur ${selection.rows.length}.`, `${count} selected out of ${selection.rows.length}.`) : '';
      master.checked = selection.rows.length > 0 && count === selection.rows.length;
      master.indeterminate = count > 0 && count < selection.rows.length;
      for (const { button, action } of buttons) {
        button.disabled = state.running || count < action.min || (action.max !== null && action.max !== undefined && count > action.max);
      }
    };

    for (const row of selection.rows) {
      const box = h('input', { type: 'checkbox', 'aria-label': t(`Sélectionner ${row.cells.filter(Boolean).slice(0, 3).join(', ')}`, `Select ${row.cells.filter(Boolean).slice(0, 3).join(', ')}`) });
      box.checked = row.checked;
      box.addEventListener('change', () => {
        row.checked = box.checked; // l'état reste dans le résultat gardé en mémoire
        refresh();
      });
      boxes.push({ box, row });
    }
    master.addEventListener('change', () => {
      for (const { box, row } of boxes) {
        box.checked = master.checked;
        row.checked = master.checked;
      }
      refresh();
    });

    const table = selection.rows.length
      ? h(
          'div',
          { class: 'readout-grid selectable', tabindex: '0', role: 'region', 'aria-label': selection.title },
          h(
            'table',
            {},
            tableCaption(selection.rows.length, selection.columns.length + 1, true),
            h('thead', {}, h('tr', {}, h('th', { scope: 'col', class: 'check-col' }, master), ...selection.columns.map((name) => h('th', { scope: 'col', text: name })))),
            h(
              'tbody',
              {},
              ...boxes.map(({ box, row }) =>
                h('tr', {}, h('td', { class: 'check-col' }, box), ...row.cells.map((cell) => h('td', { text: cell }))),
              ),
            ),
          ),
        )
      : h('p', { class: 'readout-idle', text: selection.empty_message });

    if (selection.rows.length) {
      const order = [master, ...boxes.map(({ box }) => box)];
      table.addEventListener('keydown', (event) => arrowBetweenBoxes(event, order));
    }

    const bar = h('div', { class: 'selection-actions' });
    for (const action of selection.actions) {
      const button = h('button', {
        type: 'button',
        class: action.danger ? 'btn btn-ghost btn-danger' : 'btn btn-ghost',
        text: action.label,
        onclick: () => onResultAction(utility, selection, action, checkedKeys()),
      });
      buttons.push({ button, action });
      bar.append(button);
    }
    refresh();
    return h('section', { class: 'readout-selection', 'aria-label': selection.title }, h('h3', { class: 'selection-title', text: selection.title }), table, status, bar);
  }

  /** Boîte de confirmation intégrée (accessible, aux couleurs du thème) : renvoie true ou false. */
  function confirmDialog(message, danger, warnings = []) {
    return new Promise((resolve) => {
      const dialog = h('dialog', { class: 'confirm-dialog', 'aria-labelledby': 'confirm-title' });
      const finish = (answer) => {
        dialog.close();
        dialog.remove();
        resolve(answer);
      };
      dialog.append(
        h('h3', { id: 'confirm-title', text: t('Confirmation', 'Confirmation') }),
        h('p', { text: message }),
        ...(warnings.length
          ? [
              h(
                'div',
                { class: 'confirm-warning', role: 'group', 'aria-label': t('Avertissements', 'Warnings') },
                h('p', { class: 'confirm-warning-title', text: t('Attention à ces dossiers :', 'Watch out for these folders:') }),
                h('ul', {}, ...warnings.map((text) => h('li', { text }))),
              ),
            ]
          : []),
        h(
          'div',
          { class: 'confirm-buttons' },
          h('button', { type: 'button', class: 'btn', id: 'confirm-no', text: t('Annuler', 'Cancel'), onclick: () => finish(false) }),
          h('button', { type: 'button', class: danger ? 'btn btn-danger' : 'btn btn-primary', id: 'confirm-yes', text: t('Continuer', 'Continue'), onclick: () => finish(true) }),
        ),
      );
      dialog.addEventListener('cancel', (event) => {
        event.preventDefault();
        finish(false);
      });
      document.body.append(dialog);
      dialog.showModal();
      dialog.querySelector('#confirm-no').focus(); // le choix par défaut est toujours « Annuler »
    });
  }

  /**
   * Demande avant l'analyse quand l'utilitaire voudrait les droits administrateur :
   * renvoie true pour continuer (avec ou sans), false si l'utilisateur annule ou si Multitool se relance.
   */
  function elevationDialog(message) {
    return new Promise((resolve) => {
      const dialog = h('dialog', { class: 'confirm-dialog', 'aria-labelledby': 'elevate-title' });
      const finish = (answer) => {
        dialog.close();
        dialog.remove();
        resolve(answer);
      };
      dialog.append(
        h('h3', { id: 'elevate-title', text: t('Droits administrateur', 'Administrator rights') }),
        h('p', { text: message }),
        h('p', { class: 'confirm-hint', text: t('Windows affichera sa propre demande d’autorisation. Multitool se fermera puis se rouvrira en administrateur : relancez ensuite l’analyse.', 'Windows will show its own permission request. Multitool will close then reopen as administrator: run the analysis again afterwards.') }),
        h(
          'div',
          { class: 'confirm-buttons' },
          h('button', { type: 'button', class: 'btn', id: 'elevate-cancel', text: t('Annuler', 'Cancel'), onclick: () => finish('cancel') }),
          h('button', { type: 'button', class: 'btn', id: 'elevate-skip', text: t('Continuer sans', 'Continue without'), onclick: () => finish('skip') }),
          h('button', { type: 'button', class: 'btn btn-primary', id: 'elevate-yes', text: t('Relancer en administrateur', 'Relaunch as administrator'), onclick: () => finish('admin') }),
        ),
      );
      dialog.addEventListener('cancel', (event) => {
        event.preventDefault();
        finish('cancel');
      });
      document.body.append(dialog);
      dialog.showModal();
      dialog.querySelector('#elevate-yes').focus();
    });
  }

  async function askElevation(utility) {
    if (!invoke || state.elevationSkipped.has(utility.id)) return true;
    let reason = null;
    try {
      reason = await invoke('elevation_needed', { id: utility.id, input: readValues(utility) });
    } catch {
      return true; // une vérification impossible ne doit jamais bloquer l'analyse
    }
    if (!reason) return true;
    const answer = await elevationDialog(reason);
    if (answer === 'skip') {
      state.elevationSkipped.add(utility.id); // une seule question par session
      return true;
    }
    if (answer === 'admin') {
      try {
        await invoke('relaunch_as_admin');
        announce(t('Multitool se relance en administrateur.', 'Multitool is relaunching as administrator.'));
      } catch (error) {
        showError(String(error));
      }
    }
    return false;
  }

  async function onResultAction(utility, selection, action, keys) {
    if (state.running || !utility || state.selectedId !== utility.id) return;
    const warnings = selection.rows.filter((row) => keys.includes(row.key) && row.warning).map((row) => row.warning);
    if (action.confirm && !(await confirmDialog(action.confirm.replaceAll('{n}', String(keys.length)), action.danger, warnings))) return;
    const label = keys.length ? `${action.label} (${keys.length})` : action.label;
    await execute(utility, readValues(utility), [label], (channel, values) =>
      invoke('result_action', {
        id: utility.id,
        action: action.id,
        keys,
        context: selection.context,
        input: values,
        onProgress: channel,
      }),
    );
  }

  function showError(message) {
    state.lastText = '';
    els.readoutTitle.textContent = t('Résultat', 'Result');
    els.readout.classList.add('is-error');
    els.readout.closest('.workspace')?.classList.remove('has-grid');
    els.readoutBody.replaceChildren(
      h(
        'div',
        { class: 'readout-error', role: 'alert' },
        h('p', { class: 'readout-error-title', text: t('Impossible d’exécuter l’utilitaire', 'Unable to run the utility') }),
        h('p', {}, ...softText(message)),
      ),
    );
    setCopyVisible(false);
  }

  async function onSubmit(event) {
    event.preventDefault();
    const utility = current();
    if (!utility) return;
    if (utility.live) {
      await startLive(utility, readValues(utility));
      return;
    }
    if (!(await askElevation(utility))) return;
    await execute(utility, readValues(utility), null, (channel, values) =>
      invoke('run_utility', { id: utility.id, input: values, onProgress: channel }),
    );
  }

  /**
   * Lance un appel long (exécution ou action sur un résultat) : barre d'avancement, résultat rangé
   * dans la mémoire de l'utilitaire, erreurs affichées. `params` remplace la description des réglages.
   */
  async function execute(utility, values, params, call) {
    if (!invoke) {
      showError(t('Ouvrez Multitool depuis l’application pour exécuter les utilitaires.', 'Open Multitool from the application to run the utilities.'));
      return;
    }
    const runId = ++state.runId;
    const session = sessionOf(utility.id);
    session.values = values;
    session.error = null;
    session.progress = null;
    state.running = true;
    state.runningId = utility.id;
    syncRunButton();
    els.readout.setAttribute('aria-busy', 'true');
    announce(t('Exécution en cours.', 'Running.'));

    // Le canal reçoit l'avancement envoyé par Rust pendant que la commande tourne.
    const channel = new tauri.core.Channel();
    channel.onmessage = (update) => {
      // Un message tardif d'une exécution terminée ne doit pas rouvrir la barre.
      if (!state.running || state.runId !== runId) return;
      session.progress = update;
      if (state.selectedId === utility.id) showProgress(update);
    };

    let outcome;
    try {
      outcome = { output: await call(channel, values) };
    } catch (error) {
      outcome = { error: String(error) };
    }

    state.running = false;
    state.runningId = null;
    session.progress = null;
    els.readout.removeAttribute('aria-busy');
    syncRunButton();

    // Le résultat est rangé dans la mémoire de l'utilitaire lui-même, même si l'utilisateur
    // est parti ailleurs : il le retrouvera en revenant, sans relancer l'exécution.
    let entry = null;
    if (outcome.output) {
      rememberFolders(utility, values);
      entry = { name: utility.name, params: params || describeParams(utility, values), at: new Date(), output: outcome.output };
      session.history.unshift(entry);
      window.MultitoolHistory.save(utility.id, entry);
      session.history.length = Math.min(session.history.length, HISTORY_LIMIT);
      session.shown = entry;
      window.MultitoolDashboard.refresh();
    } else {
      session.error = outcome.error;
    }
    if (state.selectedId !== utility.id) {
      announce(`${utility.name} : ${outcome.error ? 'échec' : 'terminé, résultat conservé'}.`);
      const shown = current();
      if (shown) renderSession(shown); // les boutons de l'écran affiché redeviennent actifs
      return;
    }
    renderHistoryMenu(session);
    if (outcome.error) showError(outcome.error);
    else showOutput(outcome.output, entry);
  }

  /** Le bouton reflète l'exécution en cours (une seule à la fois). */
  function syncRunButton() {
    els.run.disabled = state.running;
    const utility = current();
    if (!state.running) els.run.textContent = utility && utility.live ? LIVE_LABEL : RUN_LABEL;
    else if (state.runningId === state.selectedId) els.run.textContent = t('En cours…', 'Running…');
    else els.run.textContent = t('Un autre utilitaire est en cours…', 'Another utility is running…');
  }

  async function writeClipboard(text) {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      /* repli ci-dessous */
    }
    const area = h('textarea', { class: 'sr-only', 'aria-hidden': 'true' });
    area.value = text;
    document.body.append(area);
    area.select();
    let ok = false;
    try {
      ok = document.execCommand('copy');
    } catch {
      ok = false;
    }
    area.remove();
    return ok;
  }

  async function onCopy() {
    const ok = await writeClipboard(state.lastText);
    els.copy.textContent = ok ? t('Copié', 'Copied') : t('Copie impossible', 'Copy failed');
    announce(ok ? t('Résultat copié dans le presse-papiers.', 'Result copied to the clipboard.') : t('La copie dans le presse-papiers a échoué.', 'Copying to the clipboard failed.'));
    window.clearTimeout(state.copyTimer);
    state.copyTimer = window.setTimeout(() => (els.copy.textContent = COPY_LABEL), 2000);
  }

  /* ---------- Export PDF ---------- */

  /** Réglages utilisés pour l'exécution, en clair (ex. « Réseau à scanner : 192.168.1.0/24 »). */
  function describeParams(utility, values) {
    const lines = [];
    for (const field of utility.fields) {
      const value = values[field.id];
      const kind = field.kind.type;
      // Le texte à traiter (souvent long) et l'adresse e-mail n'ont rien à faire dans un rapport.
      if (kind === 'text_area' || kind === 'secret' || field.id === 'email') continue;
      if (kind === 'checkbox') {
        if (value) lines.push(t(`${field.label} : oui`, `${field.label}: yes`));
      } else if (kind === 'select') {
        const option = field.kind.options.find((o) => o.value === value);
        if (option) lines.push(`${field.label} : ${option.label}`);
      } else if (value !== null && value !== '') {
        lines.push(`${field.label} : ${value}`);
      }
    }
    return lines;
  }

  const pad = (n) => String(n).padStart(2, '0');

  /**
   * Voie de secours : on construit une feuille de rapport (titre, date, réglages, résultat) visible
   * uniquement à l'impression, puis on ouvre la fenêtre d'impression du système, où l'on choisit
   * « Enregistrer au format PDF ». Le rendu est celui de la fenêtre : toutes les écritures
   * (arabe, chinois, hindi…) s'impriment correctement, ce que le PDF direct ne sait pas faire.
   */
  function printReport() {
    document.getElementById('print-sheet')?.remove();
    const { name, params, at } = state.lastRun;
    const when = at.toLocaleString(I18N.locale, { dateStyle: 'long', timeStyle: 'short' });
    const sheet = h(
      'section',
      { id: 'print-sheet', 'aria-hidden': 'true' },
      h('h1', { text: t(`Multitool : ${name}`, `Multitool: ${name}`) }),
      h('p', { class: 'print-meta', text: t(`Résultat du ${when}`, `Result of ${when}`) }),
      ...(params.length ? [h('ul', { class: 'print-params' }, ...params.map((line) => h('li', { text: line })))] : []),
      ...Array.from(els.readoutBody.children).map((node) => node.cloneNode(true)),
    );
    document.body.append(sheet);
    // Le titre de la page sert de nom de fichier proposé par la fenêtre d'impression.
    const previousTitle = document.title;
    document.title = `Multitool - ${name} - ${at.getFullYear()}-${pad(at.getMonth() + 1)}-${pad(at.getDate())} ${pad(at.getHours())}h${pad(at.getMinutes())}`;
    const cleanUp = () => {
      window.removeEventListener('afterprint', cleanUp);
      document.title = previousTitle;
      sheet.remove();
    };
    window.addEventListener('afterprint', cleanUp);
    window.print();
  }

  function flashPdfLabel(text) {
    els.pdf.textContent = text;
    window.clearTimeout(state.pdfTimer);
    state.pdfTimer = window.setTimeout(() => (els.pdf.textContent = PDF_LABEL), 3000);
  }

  /** Nom de fichier proposé, sans caractère interdit sous Windows. */
  function pdfFileName(name, at) {
    const stamp = `${at.getFullYear()}-${pad(at.getMonth() + 1)}-${pad(at.getDate())} ${pad(at.getHours())}h${pad(at.getMinutes())}`;
    return `Multitool - ${name} - ${stamp}`.replace(/[\\/:*?"<>|]/g, '-');
  }

  /**
   * Bouton « Exporter en PDF » : boîte « Enregistrer sous », puis le PDF est écrit directement.
   * Si le résultat contient des écritures que la police intégrée ne dessine pas (arabe, chinois,
   * hindi…), on passe par la fenêtre d'impression pour ne rien perdre.
   */
  async function onExportPdf() {
    if (!state.lastText || !state.lastRun || !state.lastOutput) return;
    const { name, at } = state.lastRun;
    const title = t(`Multitool : ${name}`, `Multitool: ${name}`);
    const generatedAt = at.toLocaleString(I18N.locale, { dateStyle: 'long', timeStyle: 'short' });
    const dialog = tauri && tauri.dialog;
    // Le PDF direct ne dessine pas les images (code QR) : on passe alors par la fenêtre d'impression, qui les montre.
    if (invoke && dialog && dialog.save && !state.lastOutput.matrix) {
      try {
        const unsupported = await invoke('pdf_coverage', { title, output: state.lastOutput });
        if (unsupported === 0) {
          const path = await dialog.save({
            title: t('Enregistrer le PDF', 'Save the PDF'),
            defaultPath: `${pdfFileName(name, at)}.pdf`,
            filters: [{ name: t('Document PDF', 'PDF document'), extensions: ['pdf'] }],
          });
          if (!path) return; // annulé par l'utilisateur
          const saved = await invoke('export_pdf', { title, generatedAt, output: state.lastOutput, path });
          flashPdfLabel(t('PDF enregistré', 'PDF saved'));
          announce(t(`PDF enregistré : ${saved}`, `PDF saved: ${saved}`));
          return;
        }
        announce(t('Ce résultat contient des écritures que le PDF direct ne sait pas dessiner : ouverture de la fenêtre d’impression.', 'This result contains characters the direct PDF cannot draw: opening the print window.'));
      } catch (error) {
        announce(t(`Export direct impossible (${error}) : ouverture de la fenêtre d’impression.`, `Direct export failed (${error}): opening the print window.`));
      }
    }
    printReport();
  }

  /** Boutons « Exporter en CSV / JSON » et « Enregistrer l'image (SVG) » : même principe que le PDF, sans solution de repli (aucune impression). */
  async function onExportData(format, button) {
    if (!state.lastText || !state.lastRun || !state.lastOutput) return;
    const dialog = tauri && tauri.dialog;
    if (!(invoke && dialog && dialog.save)) {
      announce(t("L'export de fichiers n'est disponible que dans l'application.", "File export is only available in the application."));
      return;
    }
    const { name, at } = state.lastRun;
    const label = button.textContent;
    // CSV, JSON et SVG ont leur extension ; « download » prend celle que l'outil a choisie.
    const file = format === 'download' ? state.lastOutput.download : null;
    if (format === 'download' && !file) return;
    const extension = file ? file.extension : format;
    const kind = file ? file.kind : { csv: t('Tableur CSV', 'CSV spreadsheet'), json: t('Données JSON', 'JSON data'), svg: t('Image SVG', 'SVG image') }[format];
    try {
      const path = await dialog.save({
        title: { csv: t('Enregistrer le CSV', 'Save the CSV'), json: t('Enregistrer le JSON', 'Save the JSON'), svg: t("Enregistrer l'image", "Save the image"), download: t('Enregistrer le fichier', 'Save the file') }[format],
        defaultPath: `${pdfFileName(name, at)}.${extension}`,
        filters: [{ name: kind, extensions: [extension] }],
      });
      if (!path) return;
      const generatedAt = at.toLocaleString(I18N.locale, { dateStyle: 'long', timeStyle: 'short' });
      const saved = await invoke('export_data', { format, title: name, generatedAt, output: state.lastOutput, path });
      button.textContent = t('Fichier enregistré', 'File saved');
      announce(t(`Fichier enregistré : ${saved}`, `File saved: ${saved}`));
      window.setTimeout(() => (button.textContent = label), 3000);
    } catch (error) {
      announce(t(`Export impossible : ${error}`, `Export failed: ${error}`));
    }
  }

  /* ---------- Utilitaires en direct (capture de paquets) ---------- */

  const liveHooks = {
    announce,
    renderOutput: (output) => h('div', { class: 'live-summary-body' }, ...buildOutput(output).nodes),
    close: (id) => closeLive(id),
  };

  /** Affiche la vue en direct d'un utilitaire à la place du résultat habituel. */
  function showLive(utility) {
    const view = window.MultitoolLive.get(utility.id);
    state.lastText = '';
    els.readoutTitle.textContent = t('Flux en direct', 'Live stream');
    els.readout.classList.remove('is-error');
    els.history.hidden = true;
    els.readout.closest('.workspace')?.classList.add('has-grid');
    setCopyVisible(false);
    view.attach(els.readoutBody);
  }

  async function startLive(utility, values) {
    if (!invoke) {
      showError(t('Ouvrez Multitool depuis l’application pour exécuter les utilitaires.', 'Open Multitool from the application to run the utilities.'));
      return;
    }
    const Live = window.MultitoolLive;
    const session = sessionOf(utility.id);
    session.values = values;
    els.run.disabled = true;
    els.run.textContent = t('Démarrage…', 'Starting…');
    try {
      const old = Live.get(utility.id);
      if (old) {
        await old.dispose();
        Live.forget(utility.id);
      }
      const started = await invoke('live_start', { id: utility.id, input: values });
      Live.create(utility.id, started, liveHooks);
      announce(t('Écoute démarrée.', 'Listening started.'));
      if (state.selectedId === utility.id) showLive(utility);
    } catch (error) {
      session.error = String(error);
      if (state.selectedId === utility.id) showError(session.error);
    } finally {
      syncRunButton();
    }
  }

  async function closeLive(id) {
    const Live = window.MultitoolLive;
    const view = Live.get(id);
    if (!view) return;
    await view.dispose();
    Live.forget(id);
    const utility = state.utilities.find((u) => u.id === id);
    if (utility && state.selectedId === id) renderSession(utility);
    announce(t('Capture fermée.', 'Capture closed.'));
  }

  /* ---------- Thème ---------- */

  function syncThemeControls() {
    els.themeSelect.value = theme.theme;
    els.designSelect.value = theme.design;
    els.scaleSelect.value = String(theme.scale);
    els.contrast.setAttribute('aria-pressed', String(theme.contrast));
  }

  /* ---------- Démarrage ---------- */

  function showBanner(message) {
    els.banner.textContent = message;
    els.banner.hidden = false;
  }

  /** Au lancement : propose la mise à jour s'il existe une version plus récente sur GitHub. */
  async function checkForUpdate() {
    const toast = $('#update-toast');
    try {
      const info = await invoke('check_update');
      if (!info) return;
      state.update = info;
      window.MultitoolDashboard.refresh();
      $('#update-title').textContent = t(`La version ${info.version} est disponible (vous avez la ${info.current}).`, `Version ${info.version} is available (you have ${info.current}).`);
      const notes = $('#update-notes');
      notes.textContent = info.notes;
      notes.hidden = !info.notes;
      const hint = $('#update-hint');
      hint.hidden = true;
      const openBtn = $('#update-open');
      const laterBtn = $('#update-later');
      const openPage = async () => {
        try {
          await invoke('open_update_page', { url: info.download || info.url });
          hint.textContent = info.download
            ? t('Le téléchargement démarre dans votre navigateur. Fermez Multitool, puis lancez le fichier téléchargé.', 'The download starts in your browser. Close Multitool, then run the downloaded file.')
            : t('La page de téléchargement s’ouvre dans votre navigateur.', 'The download page opens in your browser.');
        } catch (error) {
          hint.textContent = String(error);
        }
        hint.hidden = false;
      };
      const installNow = async () => {
        openBtn.disabled = true;
        laterBtn.disabled = true;
        hint.hidden = false;
        hint.textContent = t('Téléchargement de la mise à jour…', 'Downloading the update…');
        const channel = new tauri.core.Channel();
        channel.onmessage = (p) => {
          if (p.message) hint.textContent = p.message;
        };
        try {
          await invoke('install_update', { download: info.download, sha256: info.sha256, size: info.size, onProgress: channel });
          hint.textContent = t('Mise à jour téléchargée et vérifiée. Multitool se ferme et se réinstalle tout seul : il se relancera à la fin.', 'Update downloaded and verified. Multitool closes and reinstalls itself: it will restart at the end.');
        } catch (error) {
          hint.textContent = t(`${String(error)} Vous pouvez aussi la télécharger à la main.`, `${String(error)} You can also download it by hand.`);
          openBtn.disabled = false;
          laterBtn.disabled = false;
          openBtn.textContent = t('Ouvrir la page de téléchargement', 'Open the download page');
          openBtn.onclick = openPage;
        }
      };
      openBtn.disabled = false;
      laterBtn.disabled = false;
      openBtn.textContent = info.auto ? t('Mettre à jour maintenant', 'Update now') : t('Télécharger la mise à jour', 'Download the update');
      openBtn.onclick = info.auto ? installNow : openPage;
      $('#update-later').onclick = () => {
        toast.hidden = true;
      };
      toast.hidden = false;
    } catch {
      /* Hors ligne ou limite de GitHub atteinte : on ne dérange pas l'utilisateur. */
    }
  }

  async function init() {
    els.themeSelect.addEventListener('change', (event) => theme.setTheme(event.target.value));
    els.scaleSelect.addEventListener('change', (event) => theme.setScale(event.target.value));
    els.designSelect.addEventListener('change', (event) => theme.setDesign(event.target.value));
    els.contrast.addEventListener('click', () => theme.setContrast(!theme.contrast));
    els.langSelect.value = I18N.lang;
    els.langSelect.addEventListener('change', (event) => I18N.set(event.target.value));
    document.addEventListener('themechange', syncThemeControls);
    syncThemeControls();

    // Aide : bouton « ? », croix, Échap et clic sur le fond ferment avec un fondu.
    els.helpButton.addEventListener('click', openHelp);
    els.helpClose.addEventListener('click', closeHelp);
    els.helpDialog.addEventListener('cancel', (event) => {
      event.preventDefault();
      closeHelp();
    });
    els.helpDialog.addEventListener('click', (event) => {
      if (event.target === els.helpDialog) closeHelp(); // clic sur le fond, hors de la carte
    });

    // Menu « Apparence » : un seul bouton discret qui regroupe mode, style et contraste.
    const setSettingsOpen = (open, { focusButton = false } = {}) => {
      els.settingsMenu.hidden = !open;
      els.settingsToggle.setAttribute('aria-expanded', String(open));
      if (open) els.themeSelect.focus();
      else if (focusButton) els.settingsToggle.focus();
    };
    closeSettings = () => setSettingsOpen(false);
    els.settingsToggle.addEventListener('click', () => setSettingsOpen(els.settingsMenu.hidden));
    els.historyMode.addEventListener('change', onHistoryMode);
    els.historyUnlock.addEventListener('click', () => {
      closeSettings();
      unlockHistory();
    });
    els.historyPassword.addEventListener('click', onHistoryPassword);
    els.historyClear.addEventListener('click', onHistoryClear);
    syncHistorySettings();
    document.addEventListener('click', (event) => {
      if (!els.settingsMenu.hidden && !event.target.closest('.settings')) setSettingsOpen(false);
    });
    els.settingsMenu.addEventListener('keydown', (event) => {
      if (event.key === 'Escape') {
        event.stopPropagation();
        setSettingsOpen(false, { focusButton: true });
      }
    });

    els.homeLink.addEventListener('click', () => showHome());
    els.watchLink.addEventListener('click', () => showWatches());
    els.watchAdd.addEventListener('click', onWatchAdd);
    $('#back-home').addEventListener('click', () => showHome());
    $('.brand').addEventListener('click', () => showHome());

    els.search.addEventListener('input', renderNav);
    els.search.addEventListener('keydown', (event) => {
      if (event.key === 'Escape' && els.search.value) {
        els.search.value = '';
        renderNav();
      }
    });
    els.form.addEventListener('submit', onSubmit);
    els.favorite.addEventListener('click', onFavorite);
    els.profileSelect.addEventListener('change', onProfileChange);
    els.profileSave.addEventListener('click', onProfileSave);
    els.profileDelete.addEventListener('click', onProfileDelete);
    els.copy.addEventListener('click', onCopy);
    els.pdf.addEventListener('click', onExportPdf);
    els.compare.addEventListener('click', onCompare);
    document.addEventListener('click', (event) => {
      if (linkMenu && !linkMenu.menu.contains(event.target) && event.target !== linkMenu.anchor) closeLinkMenu({ restore: false });
    });
    document.addEventListener('keydown', (event) => {
      if (event.key === 'Escape' && linkMenu) {
        event.preventDefault();
        closeLinkMenu();
      } else if (linkMenu && (event.key === 'ArrowDown' || event.key === 'ArrowUp')) {
        event.preventDefault();
        const items = [...linkMenu.menu.querySelectorAll('button')];
        const at = items.indexOf(document.activeElement);
        items[(at + (event.key === 'ArrowDown' ? 1 : items.length - 1)) % items.length].focus();
      }
    });
    els.csv.addEventListener('click', () => onExportData('csv', els.csv));
    els.json.addEventListener('click', () => onExportData('json', els.json));
    els.svg.addEventListener('click', () => onExportData('svg', els.svg));
    els.download.addEventListener('click', () => onExportData('download', els.download));
    els.history.addEventListener('change', onHistoryChange);

    document.addEventListener('keydown', (event) => {
      const mod = event.ctrlKey || event.metaKey;
      if (mod && event.key.toLowerCase() === 'k') {
        event.preventDefault();
        els.search.focus();
        els.search.select();
      } else if (mod && event.shiftKey && event.key.toLowerCase() === 'p') {
        // Ctrl+Maj+P : palette de commandes (gérée par palette.js).
      } else if (mod && (event.key === '+' || event.key === '=' || event.key === '-' || event.key === '0')) {
        // Ctrl + / Ctrl - / Ctrl 0 : taille de l'interface, comme dans un navigateur.
        event.preventDefault();
        theme.stepScale(event.key === '0' ? 0 : event.key === '-' ? -1 : 1);
      } else if (mod && event.key === 'Enter' && els.form.contains(document.activeElement)) {
        event.preventDefault();
        els.form.requestSubmit();
      }
    });

    window.MultitoolPalette.configure({
      tools: () => state.utilities,
      open: (id) => selectUtility(id),
      home: () => showHome(),
      watches: () => showWatches(),
    });

    window.MultitoolWatch.configure({
      invoke,
      listen: tauri && tauri.event ? (name, callback) => tauri.event.listen(name, callback) : null,
      announce,
      notify: notifyBanner,
      confirm: (message, warnings) => confirmDialog(message, true, warnings || []),
    });

    window.MultitoolDashboard.configure({
      invoke,
      utilities: () => state.utilities,
      results: latestResults,
      open: (id) => selectUtility(id),
      update: () => state.update || null,
    });

    // Historique chiffré : le mot de passe se demande avant que le premier outil ne relise ses résultats.
    if (historyApi.status().locked) await unlockHistory({ atLaunch: true });
    syncHistorySettings();

    if (!invoke) {
      showBanner(t('Aperçu hors application : lancez « npm run dev » pour utiliser les utilitaires.', 'Preview outside the application: run “npm run dev” to use the utilities.'));
      renderNav();
      showHome({ focus: false });
      return;
    }

    // Le moteur écrit tous ses textes (noms, champs, résultats, erreurs, notifications) dans la langue de l'interface :
    // à régler avant toute autre demande.
    try {
      await invoke('set_language', { code: I18N.lang });
    } catch {
      /* moteur ancien ou indisponible : il reste en français */
    }

    invoke('app_version').then((v) => {
      $('#app-version').textContent = `v${v}`;
    });
    // Mode portable : un badge rappelle que les données sont à côté du programme.
    invoke('portable_data_dir')
      .then((dir) => {
        if (!dir) return;
        const badge = $('#portable-badge');
        badge.hidden = false;
        badge.title = t(`Mode portable : vos données sont dans ${dir}`, `Portable mode: your data is in ${dir}`);
      })
      .catch(() => {});
    checkForUpdate();

    try {
      state.utilities = await invoke('list_utilities');
    } catch (error) {
      showBanner(t(`Impossible de charger les utilitaires : ${error}`, `Unable to load the utilities: ${error}`));
    }
    renderNav();
    showHome({ focus: false });
  }

  init();
})();
