/* Surveillances : Multitool relance un outil à intervalle régulier et prévient quand quelque chose change.
   Le travail se fait côté Rust (tâche de fond, notifications, icône) ; ce module affiche la liste, les alertes et
   la boîte « Surveiller… » des outils. */
(function () {
  'use strict';

  const INTERVALS = [
    [1, '1 minute'],
    [5, '5 minutes'],
    [15, '15 minutes'],
    [30, '30 minutes'],
    [60, '1 heure'],
    [360, '6 heures'],
    [1440, '24 heures'],
  ];
  /* Nettoyage planifié des fichiers temporaires : fréquences et ancienneté proposées (le Rust accepte 1 h à 30 jours / 1 h à 720 h). */
  const CLEAN_EVERY = [
    [1440, 'tous les jours'],
    [10080, 'toutes les semaines'],
    [43200, 'tous les mois'],
  ];
  const CLEAN_AGE = [
    [24, '1 jour'],
    [72, '3 jours'],
    [168, '7 jours'],
    [720, '30 jours'],
  ];
  const RULES = {
    rows: {
      label: 'Une ligne apparaît ou disparaît du tableau',
      hint: 'Un nouvel appareil sur le réseau, un port qui s’ouvre, un programme installé… La première colonne identifie chaque ligne. Les valeurs qui varient d’une ligne à l’autre (latence, compteurs) ne déclenchent rien.',
    },
    values: {
      label: 'Une valeur change',
      hint: 'Plus sensible : toute valeur du résultat qui change, et les lignes qui apparaissent ou disparaissent. Un résultat qui varie sans cesse (latence, compteurs) donnera beaucoup d’alertes.',
    },
    failure: {
      label: 'L’outil échoue ou se rétablit',
      hint: 'Perte de connexion, serveur qui ne répond plus, puis retour à la normale.',
    },
    keyword: {
      label: 'Un mot apparaît ou disparaît du résultat',
      hint: 'Par exemple « expire », « erreur », ou le nom d’un appareil. Majuscules et minuscules sont confondues.',
    },
  };

  let cfg = { invoke: null, listen: null, announce: () => {}, notify: () => {}, utilities: () => [] };
  let view = { background: false, tray: false, watches: [], alerts: [], cleanup: null, cleaning: false };
  /** Choix en cours dans la section « Nettoyage planifié » (gardés quand la vue se redessine). */
  let cleanDraft = null;
  let root = null;
  let visible = false;
  let timer = null;

  function el(tag, props, ...children) {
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

  const everyText = (minutes) => {
    const known = INTERVALS.find(([m]) => m === minutes);
    if (known) return known[1];
    return minutes % 1440 === 0 ? `${minutes / 1440} jours` : minutes % 60 === 0 ? `${minutes / 60} heures` : `${minutes} minutes`;
  };

  const ruleText = (rule) => {
    if (rule.kind === 'keyword') return `Un mot apparaît ou disparaît : « ${rule.word} »`;
    return (RULES[rule.kind] || { label: rule.kind }).label;
  };

  /** « à l'instant », « il y a 3 min », « il y a 2 h », « le 18/12 à 14:05 ». */
  function ago(seconds) {
    if (!seconds) return 'pas encore';
    const gap = Math.max(0, Math.round(Date.now() / 1000 - seconds));
    if (gap < 45) return 'à l’instant';
    if (gap < 3600) return `il y a ${Math.max(1, Math.round(gap / 60))} min`;
    if (gap < 86400) return `il y a ${Math.round(gap / 3600)} h`;
    return `le ${new Date(seconds * 1000).toLocaleString('fr-FR', { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' })}`;
  }

  /** « dans 3 h », « demain », « le 28/12 à 14:05 » : l'échéance d'un nettoyage. */
  function until(seconds) {
    const gap = Math.round(seconds - Date.now() / 1000);
    if (gap <= 60) return 'dans un instant';
    if (gap < 3600) return `dans ${Math.round(gap / 60)} min`;
    if (gap < 86400) return `dans ${Math.round(gap / 3600)} h`;
    return `le ${new Date(seconds * 1000).toLocaleString('fr-FR', { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' })}`;
  }

  const cleanChoice = () => {
    const c = view.cleanup;
    return {
      every: (cleanDraft && cleanDraft.every) || (c && c.every_minutes) || 1440,
      age: (cleanDraft && cleanDraft.age) || (c && c.older_than_hours) || 72,
    };
  };
  const labelOf = (list, value) => (list.find(([v]) => v === value) || [0, `${value}`])[1];

  /* ---------- Vue « Surveillances » ---------- */

  async function reload() {
    if (!cfg.invoke) return;
    try {
      view = await cfg.invoke('watch_list');
    } catch {
      return;
    }
    badge();
    if (visible) render();
  }

  function badge() {
    const count = view.watches.filter((w) => w.enabled).length;
    const node = document.getElementById('watch-count');
    if (!node) return;
    node.hidden = count === 0;
    node.textContent = String(count);
    node.setAttribute('aria-label', `${count} active${count > 1 ? 's' : ''}`);
  }

  async function act(command, args, done) {
    try {
      await cfg.invoke(command, args);
      if (done) cfg.announce(done);
    } catch (error) {
      cfg.notify(String(error));
    }
    await reload();
  }

  function watchRow(watch) {
    const failed = watch.last_status === 'failed';
    const state = !watch.enabled ? 'En pause' : !watch.last_run ? 'Première exécution en attente…' : `${failed ? 'Échec' : 'Dernière exécution'} ${ago(watch.last_run)}${watch.last_message ? ` : ${watch.last_message}` : ''}`;
    return el(
      'li',
      { class: `watch-item${failed && watch.enabled ? ' is-failed' : ''}${watch.enabled ? '' : ' is-paused'}` },
      el(
        'div',
        { class: 'watch-main' },
        el('p', { class: 'watch-title', text: watch.title }),
        watch.label ? el('p', { class: 'watch-label', text: watch.label }) : null,
        el('p', { class: 'watch-rule', text: `Toutes les ${everyText(watch.every_minutes)} · ${ruleText(watch.rule)}` }),
        el('p', { class: 'watch-state', text: state }),
      ),
      el(
        'div',
        { class: 'watch-buttons' },
        watch.enabled ? el('button', { type: 'button', class: 'btn btn-ghost', text: 'Exécuter maintenant', onclick: () => act('watch_run_now', { id: watch.id }, 'Exécution lancée.') }) : null,
        el('button', { type: 'button', class: 'btn btn-ghost', text: watch.enabled ? 'Mettre en pause' : 'Reprendre', onclick: () => act('watch_enable', { id: watch.id, enabled: !watch.enabled }, watch.enabled ? 'Surveillance en pause.' : 'Surveillance reprise.') }),
        el('button', { type: 'button', class: 'btn btn-ghost btn-danger', text: 'Supprimer', onclick: () => remove(watch) }),
      ),
    );
  }

  async function remove(watch) {
    if (cfg.confirm && !(await cfg.confirm(`Supprimer la surveillance « ${watch.title} »${watch.label ? ` (${watch.label})` : ''} et ses alertes ?`))) return;
    await act('watch_remove', { id: watch.id }, 'Surveillance supprimée.');
  }

  async function toggleBackground(input) {
    const wanted = input.checked;
    try {
      await cfg.invoke('watch_set_background', { enabled: wanted });
    } catch (error) {
      input.checked = false;
      cfg.notify(String(error));
    }
    await reload();
  }

  /** Ce que le nettoyage supprimerait maintenant : lignes « Emplacement : n fichiers, taille » et résumé. */
  function previewLines(output) {
    const grid = output.grid || { rows: [] };
    return grid.rows.map(([name, files, size]) => `${name} : ${files} fichier${files === '1' ? '' : 's'}, ${size}`);
  }
  const previewSummary = (output) => {
    const find = (label) => ((output.table || []).find((e) => e.label === label) || {}).value || '0';
    const files = find('Fichiers concernés maintenant');
    if (files === '0') return 'Maintenant : aucun fichier assez ancien.';
    return `Maintenant : ${files} fichier${files === '1' ? '' : 's'} à supprimer, ${find('Espace récupérable')} à récupérer.`;
  };

  async function toggleCleanup(input) {
    const wanted = input.checked;
    const { every, age } = cleanChoice();
    if (wanted) {
      let preview;
      try {
        preview = await cfg.invoke('watch_cleanup_preview', { olderThanHours: age });
      } catch (error) {
        input.checked = false;
        cfg.notify(String(error));
        return;
      }
      const message = `${labelOf(CLEAN_EVERY, every).replace(/^./, (c) => c.toUpperCase())}, Multitool supprimera définitivement (sans passer par la corbeille) les fichiers temporaires non modifiés depuis ${labelOf(CLEAN_AGE, age)}, dans les emplacements ci-dessous. Cela n’a lieu que tant que Multitool tourne : cochez « Continuer dans la zone de notification » pour que ça continue fenêtre fermée. ${previewSummary(preview)}`;
      if (!(cfg.confirm ? await cfg.confirm(message, previewLines(preview)) : true)) {
        input.checked = false;
        return;
      }
    }
    try {
      await cfg.invoke('watch_set_cleanup', { enabled: wanted, everyMinutes: every, olderThanHours: age });
      cfg.announce(wanted ? 'Nettoyage planifié activé.' : 'Nettoyage planifié désactivé.');
    } catch (error) {
      input.checked = !wanted;
      cfg.notify(String(error));
    }
    await reload();
  }

  /** Changement de fréquence ou d'ancienneté : appliqué tout de suite si le nettoyage est actif (confirmé si on supprime plus). */
  async function changeCleanup(field, value) {
    const before = cleanChoice();
    cleanDraft = { ...before, [field]: value };
    const active = view.cleanup && view.cleanup.enabled;
    if (!active) return;
    if (field === 'age' && value < before.age && cfg.confirm) {
      let preview = null;
      try {
        preview = await cfg.invoke('watch_cleanup_preview', { olderThanHours: value });
      } catch {
        /* l'aperçu est un plus : on demande quand même */
      }
      const text = `Les fichiers non modifiés depuis ${labelOf(CLEAN_AGE, value)} seront supprimés aussi, définitivement.${preview ? ` ${previewSummary(preview)}` : ''}`;
      if (!(await cfg.confirm(text, preview ? previewLines(preview) : []))) {
        cleanDraft = before;
        render();
        return;
      }
    }
    try {
      await cfg.invoke('watch_set_cleanup', { enabled: true, everyMinutes: cleanDraft.every, olderThanHours: cleanDraft.age });
      cfg.announce('Réglage du nettoyage enregistré.');
    } catch (error) {
      cleanDraft = before;
      cfg.notify(String(error));
    }
    await reload();
  }

  async function cleanNow() {
    const { age } = cleanChoice();
    let preview;
    try {
      preview = await cfg.invoke('watch_cleanup_preview', { olderThanHours: age });
    } catch (error) {
      cfg.notify(String(error));
      return;
    }
    const message = `Supprimer maintenant, définitivement (sans corbeille), les fichiers temporaires non modifiés depuis ${labelOf(CLEAN_AGE, age)} ? ${previewSummary(preview)}`;
    if (cfg.confirm && !(await cfg.confirm(message, previewLines(preview)))) return;
    await act('watch_cleanup_now', { olderThanHours: age }, 'Nettoyage lancé.');
  }

  async function showCleanupPreview() {
    const { age } = cleanChoice();
    let preview;
    try {
      preview = await cfg.invoke('watch_cleanup_preview', { olderThanHours: age });
    } catch (error) {
      cfg.notify(String(error));
      return;
    }
    const dialog = el('dialog', { class: 'confirm-dialog watch-dialog', 'aria-labelledby': 'clean-preview-title' });
    const close = () => {
      dialog.close();
      dialog.remove();
    };
    dialog.append(
      el('h3', { id: 'clean-preview-title', text: `Fichiers temporaires non modifiés depuis ${labelOf(CLEAN_AGE, age)}` }),
      el('ul', { class: 'clean-preview', id: 'clean-preview' }, ...previewLines(preview).map((line) => el('li', { text: line }))),
      el('p', { class: 'confirm-hint', text: `${previewSummary(preview)} Rien n’est supprimé : c’est un aperçu.` }),
      el('div', { class: 'confirm-buttons' }, el('button', { type: 'button', class: 'btn btn-primary', id: 'clean-preview-close', text: 'Fermer', onclick: close })),
    );
    dialog.addEventListener('cancel', (event) => {
      event.preventDefault();
      close();
    });
    document.body.append(dialog);
    dialog.showModal();
    dialog.querySelector('#clean-preview-close').focus();
  }

  function cleanupTile() {
    const c = view.cleanup;
    const enabled = Boolean(c && c.enabled);
    const choice = cleanChoice();
    const check = el('input', { type: 'checkbox', id: 'cleanup-enabled', onchange: (event) => toggleCleanup(event.target) });
    check.checked = enabled;
    const every = el(
      'select',
      { id: 'cleanup-every', class: 'prompt-input', onchange: (event) => changeCleanup('every', Number(event.target.value)) },
      ...CLEAN_EVERY.map(([m, text]) => el('option', { value: String(m), text, selected: m === choice.every })),
    );
    const age = el(
      'select',
      { id: 'cleanup-age', class: 'prompt-input', onchange: (event) => changeCleanup('age', Number(event.target.value)) },
      ...CLEAN_AGE.map(([h, text]) => el('option', { value: String(h), text, selected: h === choice.age })),
    );
    const lines = [];
    if (view.cleaning) lines.push('Nettoyage en cours…');
    else if (enabled) lines.push(`Prochain nettoyage : ${until(c.next_run)}.`);
    else lines.push('Désactivé : rien n’est supprimé tout seul.');
    if (c && c.last_run) lines.push(`Dernier nettoyage ${ago(c.last_run)} : ${c.last_message}`);
    return el(
      'section',
      { class: 'tile watch-options', 'aria-labelledby': 'watch-clean-title' },
      el('h2', { class: 'tile-title', id: 'watch-clean-title', text: 'Nettoyage planifié' }),
      el('label', { class: 'watch-check', for: 'cleanup-enabled' }, check, el('span', { text: 'Nettoyer automatiquement les fichiers temporaires' })),
      el(
        'div',
        { class: 'clean-fields' },
        el('div', {}, el('label', { for: 'cleanup-every', class: 'password-label', text: 'Fréquence' }), every),
        el('div', {}, el('label', { for: 'cleanup-age', class: 'password-label', text: 'Fichiers non modifiés depuis' }), age),
      ),
      el('div', { class: `clean-state${c && c.last_run && !c.last_ok ? ' is-failed' : ''}`, id: 'cleanup-state' }, ...lines.map((line) => el('p', { class: 'watch-state', text: line }))),
      el(
        'div',
        { class: 'watch-buttons' },
        el('button', { type: 'button', class: 'btn btn-ghost', id: 'cleanup-preview', text: 'Voir ce qui serait nettoyé', onclick: showCleanupPreview }),
        el('button', { type: 'button', class: 'btn btn-ghost btn-danger', id: 'cleanup-now', text: 'Nettoyer maintenant', disabled: view.cleaning, onclick: cleanNow }),
      ),
      el('p', { class: 'tile-note', text: 'Les fichiers sont supprimés définitivement, sans passer par la corbeille. Seuls les dossiers de fichiers temporaires et de caches de l’outil « Nettoyeur de fichiers temporaires » sont concernés (le dossier des fichiers récents n’en fait jamais partie). Le nettoyage ne tourne que tant que Multitool est ouvert.' }),
    );
  }

  function render() {
    if (!root) return;
    const background = el('input', { type: 'checkbox', id: 'watch-background', onchange: (event) => toggleBackground(event.target) });
    background.checked = view.background;
    const active = view.watches.filter((w) => w.enabled).length;
    const note = view.background
      ? view.tray
        ? 'Fermer la fenêtre la cache : les surveillances actives et le nettoyage planifié continuent. Pour rouvrir ou quitter : icône de Multitool dans la zone de notification.'
        : 'Réglage actif, mais l’icône de la zone de notification n’a pas pu être créée : la fenêtre se ferme normalement.'
      : 'Désactivé : les surveillances et le nettoyage planifié tournent tant que Multitool est ouvert (fenêtre réduite comprise) ; fermer la fenêtre les arrête.';

    root.replaceChildren(
      el(
        'header',
        { class: 'dash-head' },
        el(
          'div',
          {},
          el('h1', { class: 'dash-title', id: 'watch-title', text: 'Surveillances' }),
          el('p', { class: 'dash-subtitle', text: 'Multitool relance un outil à intervalle régulier et vous prévient quand quelque chose change. Pour en ajouter une : ouvrez un outil, réglez-le, puis « Surveiller… ».' }),
        ),
      ),
      el(
        'section',
        { class: 'tile watch-options', 'aria-labelledby': 'watch-bg-title' },
        el('h2', { class: 'tile-title', id: 'watch-bg-title', text: 'Arrière-plan' }),
        el('label', { class: 'watch-check', for: 'watch-background' }, background, el('span', { text: 'Continuer dans la zone de notification quand je ferme la fenêtre' })),
        el('p', { class: 'tile-note', id: 'watch-background-note', text: note }),
      ),
      cleanupTile(),
      el(
        'section',
        { class: 'tile', 'aria-labelledby': 'watch-list-title' },
        el('h2', { class: 'tile-title', id: 'watch-list-title', text: `Surveillances actives : ${active} sur ${view.watches.length}` }),
        view.watches.length
          ? el('ul', { class: 'watch-list', id: 'watch-list' }, ...view.watches.map(watchRow))
          : el('p', { class: 'tile-note', id: 'watch-empty', text: 'Aucune surveillance pour le moment. Ouvrez un outil de réseau, de sécurité ou de système, réglez-le, puis cliquez sur « Surveiller… » à côté de « Exécuter ».' }),
      ),
      el(
        'section',
        { class: 'tile', 'aria-labelledby': 'watch-alerts-title' },
        el(
          'div',
          { class: 'watch-alerts-head' },
          el('h2', { class: 'tile-title', id: 'watch-alerts-title', text: 'Alertes récentes' }),
          view.alerts.length ? el('button', { type: 'button', class: 'btn btn-ghost', id: 'watch-clear', text: 'Effacer', onclick: () => act('watch_clear_alerts', {}, 'Alertes effacées.') }) : null,
        ),
        view.alerts.length
          ? el(
              'ul',
              { class: 'watch-alerts', id: 'watch-alerts' },
              ...view.alerts.map((alert) =>
                el(
                  'li',
                  {},
                  el('p', { class: 'watch-alert-head', text: `${alert.title} · ${ago(alert.at)}` }),
                  el('p', { class: 'watch-alert-text', text: alert.message }),
                ),
              ),
            )
          : el('p', { class: 'tile-note', text: 'Aucune alerte pour le moment.' }),
      ),
    );
  }

  /* ---------- Boîte « Surveiller… » ---------- */

  /**
   * Propose de surveiller `utility` avec les réglages `values`. `label` résume les réglages ; `hasGrid` : le dernier résultat
   * de l'outil avait un tableau (règle proposée : les lignes), sinon les valeurs.
   */
  function openAdd(utility, values, label, hasGrid) {
    return new Promise((resolve) => {
      const dialog = el('dialog', { class: 'confirm-dialog watch-dialog', 'aria-labelledby': 'watch-dialog-title' });
      const every = el('select', { id: 'watch-every', class: 'prompt-input' }, ...INTERVALS.map(([m, text]) => el('option', { value: String(m), text, selected: m === 15 })));
      const rule = el('select', { id: 'watch-rule', class: 'prompt-input' }, ...Object.entries(RULES).map(([key, r]) => el('option', { value: key, text: r.label })));
      rule.value = hasGrid === false ? 'values' : 'rows';
      const word = el('input', { type: 'text', id: 'watch-word', class: 'prompt-input', maxlength: '60', placeholder: 'ex. expire', autocomplete: 'off' });
      const wordRow = el('div', { hidden: true }, el('label', { for: 'watch-word', class: 'password-label', text: 'Mot ou phrase à surveiller' }), word);
      const hint = el('p', { class: 'confirm-hint', id: 'watch-hint' });
      const problem = el('p', { class: 'prompt-hint', role: 'alert' });
      const sync = () => {
        hint.textContent = RULES[rule.value].hint;
        wordRow.hidden = rule.value !== 'keyword';
      };
      rule.addEventListener('change', sync);
      const finish = (answer) => {
        dialog.close();
        dialog.remove();
        resolve(answer);
      };
      const submit = async (event) => {
        event.preventDefault();
        const chosen = rule.value === 'keyword' ? { kind: 'keyword', word: word.value.trim() } : { kind: rule.value };
        try {
          await cfg.invoke('watch_add', { tool: utility.id, input: values, label, everyMinutes: Number(every.value), rule: chosen });
        } catch (error) {
          problem.textContent = String(error);
          return;
        }
        finish(true);
        cfg.announce('Surveillance ajoutée.');
        cfg.notify('Surveillance ajoutée : la première exécution sert de référence, les alertes viennent ensuite. Elle est dans « Surveillances » (menu de gauche).');
        reload();
      };
      dialog.append(
        el(
          'form',
          { onsubmit: submit },
          el('h3', { id: 'watch-dialog-title', text: `Surveiller « ${utility.name} »` }),
          label ? el('p', { class: 'watch-label', text: label }) : null,
          el('label', { for: 'watch-every', class: 'password-label', text: 'Relancer toutes les' }),
          every,
          el('label', { for: 'watch-rule', class: 'password-label', text: 'Prévenir quand' }),
          rule,
          wordRow,
          hint,
          el('p', { class: 'confirm-hint', text: 'Multitool relance l’outil avec ces réglages, sans rien modifier. La première exécution sert de référence : seuls les changements suivants déclenchent une alerte.' }),
          problem,
          el(
            'div',
            { class: 'confirm-buttons' },
            el('button', { type: 'button', class: 'btn', id: 'watch-cancel', text: 'Annuler', onclick: () => finish(false) }),
            el('button', { type: 'submit', class: 'btn btn-primary', id: 'watch-submit', text: 'Surveiller' }),
          ),
        ),
      );
      dialog.addEventListener('cancel', (event) => {
        event.preventDefault();
        finish(false);
      });
      document.body.append(dialog);
      dialog.showModal();
      sync();
      every.focus();
    });
  }

  /* ---------- Interface du module ---------- */

  function show() {
    visible = true;
    root.hidden = false;
    render();
    reload();
    window.clearInterval(timer);
    timer = window.setInterval(() => visible && render(), 30000); // « il y a 3 min » reste juste
  }

  function hide() {
    visible = false;
    window.clearInterval(timer);
    if (root) root.hidden = true;
  }

  function configure(options) {
    cfg = { ...cfg, ...options };
    root = document.getElementById('watch-view');
    if (cfg.listen) {
      cfg.listen('watch-update', () => reload());
      cfg.listen('watch-alert', (event) => {
        const alert = event.payload || {};
        cfg.notify(alert.watch ? `Surveillance « ${alert.title} » : ${alert.message}` : `${alert.title} : ${alert.message}`);
        reload();
      });
    }
    reload();
  }

  window.MultitoolWatch = { configure, show, hide, openAdd, reload, isVisible: () => visible };
})();
