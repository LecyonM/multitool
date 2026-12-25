/* Palette de commandes (Ctrl+Maj+P) : on tape quelques lettres, on choisit avec les flèches, Entrée valide.
   Elle réunit les outils (« Aller à… ») et les actions courantes : thème, contraste, style, taille de l'interface,
   exécuter, copier, exporter, aide. Elle ne fait rien que l'interface ne sache déjà faire : chaque action appuie
   sur le bouton ou appelle la fonction existante. app.js la configure avec `configure` (liste des outils, ouverture). */
(() => {
  'use strict';

  const MAX_ITEMS = 60;
  const theme = window.MultitoolTheme;
  let config = { tools: () => [], open: () => {}, home: () => {}, watches: () => {} };
  let dialog;
  let input;
  let list;
  let items = [];
  let active = 0;
  let returnFocus = null;

  /** Minuscules sans accents : « systeme » trouve « Système ». */
  const fold = (text) => text.normalize('NFD').replace(/[\u0300-\u036f]/g, '').toLowerCase();

  /** Appuie sur un bouton de la page s'il est présent, visible et actif ; renvoie vrai si c'est fait. */
  function press(id) {
    const button = document.getElementById(id);
    if (!button || button.hidden || button.disabled || button.closest('[hidden]')) return false;
    button.click();
    return true;
  }

  /** Toutes les commandes disponibles à cet instant (certaines dépendent de l'outil ouvert). */
  function commands() {
    const list = [];
    // Les actions de l'outil ouvert viennent en tête : ce sont les plus probables quand on ouvre la palette sans rien taper.
    const add = (label, hint, run, extra = '') => list.push({ label, hint, run, search: fold(`${label} ${hint} ${extra}`) });

    // Actions sur l'outil affiché : seulement si le bouton correspondant est visible.
    const here = [
      ['run-button', 'Exécuter l’outil', 'Ctrl Entrée'],
      ['copy-result', 'Copier le résultat', ''],
      ['export-pdf', 'Exporter le résultat en PDF', ''],
      ['export-csv', 'Exporter le résultat en CSV', ''],
      ['export-json', 'Exporter le résultat en JSON', ''],
      ['compare-result', 'Comparer avec le relevé précédent', ''],
      ['help-button', 'Afficher l’aide de l’outil', ''],
      ['favorite-button', 'Ajouter aux favoris', ''], // le libellé suit l’état (voir plus bas)
      ['profile-save', 'Enregistrer les réglages dans un profil', ''],
    ];
    for (const [id, label, hint] of here) {
      const button = document.getElementById(id);
      if (button && !button.hidden && !button.disabled && !button.closest('[hidden]')) {
        const text = id === 'favorite-button' ? button.title || label : label;
        add(text, hint ? `Action · ${hint}` : 'Action', () => press(id), id === 'favorite-button' ? 'favori etoile' : '');
      }
    }

    add('Tableau de bord', 'Aller à', () => config.home(), 'accueil');
    add('Surveillances', 'Aller à', () => config.watches(), 'alertes arrière-plan notification');
    for (const tool of config.tools()) add(tool.name, `Outil · ${tool.category}`, () => config.open(tool.id), `${tool.id} ${tool.description || ''}`);

    if (theme) {
      add('Thème clair', 'Apparence', () => theme.setTheme('light'));
      add('Thème sombre', 'Apparence', () => theme.setTheme('dark'));
      add('Thème automatique (suit le système)', 'Apparence', () => theme.setTheme('auto'));
      add(theme.contrast ? 'Désactiver le contraste élevé' : 'Activer le contraste élevé', 'Apparence', () => theme.setContrast(!theme.contrast), 'accessibilite');
      add('Agrandir l’interface', 'Apparence · Ctrl +', () => theme.stepScale(1), 'zoom taille');
      add('Réduire l’interface', 'Apparence · Ctrl −', () => theme.stepScale(-1), 'zoom taille');
      add('Taille normale de l’interface (100 %)', 'Apparence · Ctrl 0', () => theme.stepScale(0), 'zoom taille');
      // Les noms des styles viennent de la liste déroulante des réglages : une seule source.
      for (const option of document.querySelectorAll('#design-select option')) {
        add(`Style : ${option.textContent.trim()}`, 'Apparence', () => theme.setDesign(option.value), 'design');
      }
    }

    return list;
  }

  /** Commandes qui contiennent tous les mots saisis ; celles dont le libellé commence par la saisie passent d'abord. */
  function filter(all, query) {
    const words = fold(query).split(/\s+/).filter(Boolean);
    if (!words.length) return all.slice(0, MAX_ITEMS);
    const hits = all.filter((c) => words.every((w) => c.search.includes(w)));
    const start = (c) => (fold(c.label).startsWith(words[0]) ? 0 : 1);
    return hits.sort((a, b) => start(a) - start(b)).slice(0, MAX_ITEMS);
  }

  function render() {
    items = filter(commands(), input.value);
    active = Math.min(active, Math.max(items.length - 1, 0));
    list.replaceChildren(
      ...(items.length
        ? items.map((item, index) => {
            const row = document.createElement('li');
            row.id = `palette-item-${index}`;
            row.className = 'palette-item';
            row.setAttribute('role', 'option');
            row.setAttribute('aria-selected', String(index === active));
            const label = document.createElement('span');
            label.className = 'palette-label';
            label.textContent = item.label;
            const hint = document.createElement('span');
            hint.className = 'palette-hint';
            hint.textContent = item.hint;
            row.append(label, hint);
            row.addEventListener('click', () => choose(index));
            return row;
          })
        : [Object.assign(document.createElement('li'), { className: 'palette-empty', textContent: 'Aucune commande ne correspond.' })]),
    );
    input.setAttribute('aria-activedescendant', items.length ? `palette-item-${active}` : '');
    list.children[active]?.scrollIntoView?.({ block: 'nearest' });
  }

  function move(step) {
    if (!items.length) return;
    active = (active + step + items.length) % items.length;
    render();
  }

  function choose(index) {
    const item = items[index];
    if (!item) return;
    close();
    item.run();
  }

  function open() {
    if (dialog.open) return;
    returnFocus = document.activeElement;
    input.value = '';
    active = 0;
    dialog.showModal();
    render();
    input.focus();
  }

  function close() {
    if (dialog.open) dialog.close();
  }

  function build() {
    dialog = document.createElement('dialog');
    dialog.id = 'palette-dialog';
    dialog.className = 'palette-dialog';
    dialog.setAttribute('aria-label', 'Palette de commandes');
    input = document.createElement('input');
    input.type = 'text';
    input.className = 'palette-input';
    input.placeholder = 'Tapez une commande ou un outil…';
    input.autocomplete = 'off';
    input.spellcheck = false;
    input.setAttribute('role', 'combobox');
    input.setAttribute('aria-expanded', 'true');
    input.setAttribute('aria-controls', 'palette-list');
    input.setAttribute('aria-label', 'Commande à exécuter');
    list = document.createElement('ul');
    list.id = 'palette-list';
    list.className = 'palette-list';
    list.setAttribute('role', 'listbox');
    list.setAttribute('aria-label', 'Commandes');
    dialog.append(input, list);
    document.body.append(dialog);
    input.addEventListener('input', () => {
      active = 0;
      render();
    });
    input.addEventListener('keydown', (event) => {
      if (event.key === 'ArrowDown') (event.preventDefault(), move(1));
      else if (event.key === 'ArrowUp') (event.preventDefault(), move(-1));
      else if (event.key === 'Enter') (event.preventDefault(), choose(active));
    });
    // Un clic en dehors de la boîte (sur le fond assombri) la ferme.
    dialog.addEventListener('click', (event) => {
      if (event.target === dialog) close();
    });
    dialog.addEventListener('close', () => {
      if (returnFocus && document.contains(returnFocus)) returnFocus.focus();
    });
  }

  document.addEventListener('keydown', (event) => {
    if ((event.ctrlKey || event.metaKey) && event.shiftKey && event.key.toLowerCase() === 'p') {
      event.preventDefault();
      if (!dialog) build();
      open();
    }
  });

  window.MultitoolPalette = {
    configure(next) {
      config = { ...config, ...next };
    },
    open() {
      if (!dialog) build();
      open();
    },
    // Exposés pour les tests.
    _filter: filter,
    _fold: fold,
  };
})();
