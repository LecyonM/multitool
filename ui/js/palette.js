/* Palette de commandes (Ctrl+Maj+P) : on tape quelques lettres, on choisit avec les flèches, Entrée valide.
   Elle réunit les outils (« Aller à… ») et les actions courantes : thème, contraste, style, taille de l'interface,
   exécuter, copier, exporter, aide. Elle ne fait rien que l'interface ne sache déjà faire : chaque action appuie
   sur le bouton ou appelle la fonction existante. app.js la configure avec `configure` (liste des outils, ouverture). */
(() => {
  'use strict';

  const { t } = window.MultitoolI18n;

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

  /** Bouton utilisable : visible et actif. Ceux du menu « Exporter » comptent aussi quand le menu est replié. */
  function usable(button) {
    if (!button || button.hidden || button.disabled) return false;
    const menu = button.closest('.pop-menu');
    return !(menu ? menu.parentElement.querySelector('[aria-haspopup]') : button).closest('[hidden]');
  }

  /** Appuie sur un bouton de la page s'il est présent, visible et actif ; renvoie vrai si c'est fait. */
  function press(id) {
    const button = document.getElementById(id);
    if (!usable(button)) return false;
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
      ['run-button', t('Exécuter l’outil', 'Run the tool'), t('Ctrl Entrée', 'Ctrl Enter')],
      ['copy-result', t('Copier le résultat', 'Copy the result'), ''],
      ['export-pdf', t('Exporter le résultat en PDF', 'Export the result as PDF'), ''],
      ['export-csv', t('Exporter le résultat en CSV', 'Export the result as CSV'), ''],
      ['export-json', t('Exporter le résultat en JSON', 'Export the result as JSON'), ''],
      ['compare-result', t('Comparer avec le relevé précédent', 'Compare with the previous reading'), ''],
      ['help-button', t('Afficher l’aide de l’outil', 'Show the tool\'s help'), ''],
      ['favorite-button', t('Ajouter aux favoris', 'Add to favorites'), ''], // le libellé suit l’état (voir plus bas)
      ['profile-save', t('Enregistrer les réglages dans un profil', 'Save the settings in a profile'), ''],
    ];
    for (const [id, label, hint] of here) {
      const button = document.getElementById(id);
      if (usable(button)) {
        const text = id === 'favorite-button' ? button.title || label : label;
        add(text, hint ? t(`Action · ${hint}`, `Action · ${hint}`) : t('Action', 'Action'), () => press(id), id === 'favorite-button' ? t('favori etoile', 'favorite star favori etoile') : '');
      }
    }

    add(t('Tableau de bord', 'Dashboard'), t('Aller à', 'Go to'), () => config.home(), t('accueil', 'home'));
    add(t('Surveillances', 'Watches'), t('Aller à', 'Go to'), () => config.watches(), t('alertes arrière-plan notification', 'alerts background notification alertes arrière-plan'));
    const INTENT_WORDS = {
      connection_info: 'ma connexion internet adresse ip wifi',
      network_scanner: 'appareils sur le réseau qui est connecté',
      port_scanner: 'ports ouverts d un appareil',
      disk_usage: 'espace disque plein place occupée',
      temp_cleaner: 'nettoyer fichiers temporaires libérer place',
      dns_lookup: 'adresse d un site résolution dns',
      file_hash: 'empreinte checksum sha256 md5 d un fichier',
      bulk_rename: 'renommer plusieurs fichiers d un coup',
      duplicates: 'fichiers en double doublons',
      qr_generator: 'créer un code qr',
      text_diff: 'comparer deux textes différences',
      format_converter: 'convertir json yaml csv xml',
      security_audit: 'audit de sécurité de la machine',
      startup_manager: 'programmes qui se lancent au démarrage',
    };
    for (const tool of config.tools()) add(tool.name, t(`Outil · ${tool.category}`, `Tool · ${tool.category}`), () => config.open(tool.id), `${tool.id} ${tool.description || ''} ${INTENT_WORDS[tool.id] || ''}`);

    if (theme) {
      add(t('Passer l’interface en anglais', 'Switch the interface to French'), t('Langue', 'Language'), () => window.MultitoolI18n.set(window.MultitoolI18n.isEn ? 'fr' : 'en'), 'language langue english anglais francais french');
      add(t('Thème clair', 'Light theme'), t('Apparence', 'Appearance'), () => theme.setTheme('light'));
      add(t('Thème sombre', 'Dark theme'), t('Apparence', 'Appearance'), () => theme.setTheme('dark'));
      add(t('Thème automatique (suit le système)', 'Automatic theme (follows the system)'), t('Apparence', 'Appearance'), () => theme.setTheme('auto'));
      add(theme.contrast ? t('Désactiver le contraste élevé', 'Turn off high contrast') : t('Activer le contraste élevé', 'Turn on high contrast'), t('Apparence', 'Appearance'), () => theme.setContrast(!theme.contrast), t('accessibilite', 'accessibility'));
      add(t('Agrandir l’interface', 'Make the interface larger'), t('Apparence · Ctrl +', 'Appearance · Ctrl +'), () => theme.stepScale(1), t('zoom taille', 'zoom size taille'));
      add(t('Réduire l’interface', 'Make the interface smaller'), t('Apparence · Ctrl −', 'Appearance · Ctrl −'), () => theme.stepScale(-1), t('zoom taille', 'zoom size taille'));
      add(t('Taille normale de l’interface (100 %)', 'Normal interface size (100%)'), t('Apparence · Ctrl 0', 'Appearance · Ctrl 0'), () => theme.stepScale(0), t('zoom taille', 'zoom size taille'));
      // Les noms des styles viennent de la liste déroulante des réglages : une seule source.
      for (const option of document.querySelectorAll('#design-select option')) {
        add(t(`Style : ${option.textContent.trim()}`, `Style: ${option.textContent.trim()}`), t('Apparence', 'Appearance'), () => theme.setDesign(option.value), t('design', 'design style'));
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
        : [Object.assign(document.createElement('li'), { className: 'palette-empty', textContent: t('Aucune commande ne correspond.', 'No command matches.') })]),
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
    dialog.setAttribute('aria-label', t('Palette de commandes', 'Command palette'));
    input = document.createElement('input');
    input.type = 'text';
    input.className = 'palette-input';
    input.placeholder = t('Que voulez-vous faire ? (outil, action, réglage)…', 'What do you want to do? (tool, action, setting)…');
    input.autocomplete = 'off';
    input.spellcheck = false;
    input.setAttribute('role', 'combobox');
    input.setAttribute('aria-expanded', 'true');
    input.setAttribute('aria-controls', 'palette-list');
    input.setAttribute('aria-label', t('Commande à exécuter', 'Command to run'));
    list = document.createElement('ul');
    list.id = 'palette-list';
    list.className = 'palette-list';
    list.setAttribute('role', 'listbox');
    list.setAttribute('aria-label', t('Commandes', 'Commands'));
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
