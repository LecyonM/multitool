/* Surveillances : Multitool relance un outil à intervalle régulier et prévient quand quelque chose change.
   Le travail se fait côté Rust (tâche de fond, notifications, icône) ; ce module affiche la liste, les alertes et
   la boîte « Surveiller… » des outils. */
(function () {
  'use strict';

  const I18N = window.MultitoolI18n;
  const { t } = I18N;

  const INTERVALS = [
    [1, '1 minute'],
    [5, '5 minutes'],
    [15, '15 minutes'],
    [30, '30 minutes'],
    [60, t('1 heure', '1 hour')],
    [360, t('6 heures', '6 hours')],
    [1440, t('24 heures', '24 hours')],
  ];
  /* Nettoyage planifié des fichiers temporaires : fréquences et ancienneté proposées (le Rust accepte 1 h à 30 jours / 1 h à 720 h). */
  const CLEAN_EVERY = [
    [1440, t('tous les jours', 'every day')],
    [10080, t('toutes les semaines', 'every week')],
    [43200, t('tous les mois', 'every month')],
  ];
  const CLEAN_AGE = [
    [24, t('1 jour', '1 day')],
    [72, t('3 jours', '3 days')],
    [168, t('7 jours', '7 days')],
    [720, t('30 jours', '30 days')],
  ];
  const RULES = {
    rows: {
      label: t('Une ligne apparaît ou disparaît du tableau', 'A row appears or disappears from the table'),
      hint: t('Un nouvel appareil sur le réseau, un port qui s’ouvre, un programme installé… La première colonne identifie chaque ligne. Les valeurs qui varient d’une ligne à l’autre (latence, compteurs) ne déclenchent rien.', 'A new device on the network, a port that opens, an installed program… The first column identifies each row. Values that vary from one row to another (latency, counters) trigger nothing.'),
    },
    values: {
      label: t('Une valeur change', 'A value changes'),
      hint: t('Plus sensible : toute valeur du résultat qui change, et les lignes qui apparaissent ou disparaissent. Un résultat qui varie sans cesse (latence, compteurs) donnera beaucoup d’alertes.', 'More sensitive: any value of the result that changes, plus rows that appear or disappear. A result that keeps varying (latency, counters) will give many alerts.'),
    },
    failure: {
      label: t('L’outil échoue ou se rétablit', 'The tool fails or recovers'),
      hint: t('Perte de connexion, serveur qui ne répond plus, puis retour à la normale.', 'Connection lost, server no longer answering, then back to normal.'),
    },
    keyword: {
      label: t('Un mot apparaît ou disparaît du résultat', 'A word appears or disappears from the result'),
      hint: t('Par exemple « expire », « erreur », ou le nom d’un appareil. Majuscules et minuscules sont confondues.', 'For example “expires”, “error”, or a device name. Upper and lower case are treated the same.'),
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
    if (rule.kind === 'keyword') return t(`Un mot apparaît ou disparaît : « ${rule.word} »`, `A word appears or disappears: “${rule.word}”`);
    return (RULES[rule.kind] || { label: rule.kind }).label;
  };

  /** « à l'instant », « il y a 3 min », « il y a 2 h », « le 18/12 à 14:05 ». */
  function ago(seconds) {
    if (!seconds) return t('pas encore', 'not yet');
    const gap = Math.max(0, Math.round(Date.now() / 1000 - seconds));
    if (gap < 45) return t('à l’instant', 'just now');
    if (gap < 3600) return t(`il y a ${Math.max(1, Math.round(gap / 60))} min`, `${Math.max(1, Math.round(gap / 60))} min ago`);
    if (gap < 86400) return t(`il y a ${Math.round(gap / 3600)} h`, `${Math.round(gap / 3600)} h ago`);
    return t(`le ${new Date(seconds * 1000).toLocaleString(I18N.locale, { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' })}`, `on ${new Date(seconds * 1000).toLocaleString(I18N.locale, { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' })}`);
  }

  /** « dans 3 h », « demain », « le 28/12 à 14:05 » : l'échéance d'un nettoyage. */
  function until(seconds) {
    const gap = Math.round(seconds - Date.now() / 1000);
    if (gap <= 60) return t('dans un instant', 'in a moment');
    if (gap < 3600) return t(`dans ${Math.round(gap / 60)} min`, `in ${Math.round(gap / 60)} min`);
    if (gap < 86400) return t(`dans ${Math.round(gap / 3600)} h`, `in ${Math.round(gap / 3600)} h`);
    return t(`le ${new Date(seconds * 1000).toLocaleString(I18N.locale, { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' })}`, `on ${new Date(seconds * 1000).toLocaleString(I18N.locale, { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' })}`);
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
    const state = !watch.enabled ? t('En pause', 'Paused') : !watch.last_run ? t('Première exécution en attente…', 'First run pending…') : `${failed ? 'Échec' : 'Dernière exécution'} ${ago(watch.last_run)}${watch.last_message ? ` : ${watch.last_message}` : ''}`;
    return el(
      'li',
      { class: `watch-item${failed && watch.enabled ? ' is-failed' : ''}${watch.enabled ? '' : ' is-paused'}` },
      el(
        'div',
        { class: 'watch-main' },
        el('p', { class: 'watch-title', text: watch.title }),
        watch.label ? el('p', { class: 'watch-label', text: watch.label }) : null,
        el('p', { class: 'watch-rule', text: t(`Toutes les ${everyText(watch.every_minutes)} · ${ruleText(watch.rule)}`, `Every ${everyText(watch.every_minutes)} · ${ruleText(watch.rule)}`) }),
        el('p', { class: 'watch-state', text: state }),
      ),
      el(
        'div',
        { class: 'watch-buttons' },
        watch.enabled ? el('button', { type: 'button', class: 'btn btn-ghost', text: t('Exécuter maintenant', 'Run now'), onclick: () => act('watch_run_now', { id: watch.id }, t('Exécution lancée.', 'Run started.')) }) : null,
        el('button', { type: 'button', class: 'btn btn-ghost', text: watch.enabled ? t('Mettre en pause', 'Pause') : t('Reprendre', 'Resume'), onclick: () => act('watch_enable', { id: watch.id, enabled: !watch.enabled }, watch.enabled ? t('Surveillance en pause.', 'Watch paused.') : t('Surveillance reprise.', 'Watch resumed.')) }),
        el('button', { type: 'button', class: 'btn btn-ghost btn-danger', text: t('Supprimer', 'Delete'), onclick: () => remove(watch) }),
      ),
    );
  }

  async function remove(watch) {
    if (cfg.confirm && !(await cfg.confirm(t(`Supprimer la surveillance « ${watch.title} »${watch.label ? ` (${watch.label})` : ''} et ses alertes ?`, `Delete the watch “${watch.title}”${watch.label ? ` (${watch.label})` : ''} and its alerts?`)))) return;
    await act('watch_remove', { id: watch.id }, t('Surveillance supprimée.', 'Watch deleted.'));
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
    return grid.rows.map(([name, files, size]) => t(`${name} : ${files} fichier${files === '1' ? '' : 's'}, ${size}`, `${name}: ${files} file${files === '1' ? '' : 's'}, ${size}`));
  }
  const previewSummary = (output) => {
    // Libellés du moteur, dans la langue choisie (voir le Nettoyeur de fichiers temporaires).
    const find = (labels) => ((output.table || []).find((e) => [].concat(labels).includes(e.label)) || {}).value || '0';
    const files = find(['Fichiers concernés maintenant', 'Files affected now']);
    if (files === '0') return t('Maintenant : aucun fichier assez ancien.', 'Right now: no file old enough.');
    return t(`Maintenant : ${files} fichier${files === '1' ? '' : 's'} à supprimer, ${find(['Espace récupérable', 'Recoverable space'])} à récupérer.`, `Right now: ${files} file${files === '1' ? '' : 's'} to delete, ${find(['Espace récupérable', 'Recoverable space'])} to recover.`);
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
      const message = t(`${labelOf(CLEAN_EVERY, every).replace(/^./, (c) => c.toUpperCase())}, Multitool supprimera définitivement (sans passer par la corbeille) les fichiers temporaires non modifiés depuis ${labelOf(CLEAN_AGE, age)}, dans les emplacements ci-dessous. Cela n’a lieu que tant que Multitool tourne : cochez « Continuer dans la zone de notification » pour que ça continue fenêtre fermée. ${previewSummary(preview)}`, `${labelOf(CLEAN_EVERY, every).replace(/^./, (c) => c.toUpperCase())}, Multitool will permanently delete (without going through the recycle bin) the temporary files not modified for ${labelOf(CLEAN_AGE, age)}, in the locations below. This only happens while Multitool is running: tick “Continue in the notification area” so that it keeps going with the window closed. ${previewSummary(preview)}`);
      if (!(cfg.confirm ? await cfg.confirm(message, previewLines(preview)) : true)) {
        input.checked = false;
        return;
      }
    }
    try {
      await cfg.invoke('watch_set_cleanup', { enabled: wanted, everyMinutes: every, olderThanHours: age });
      cfg.announce(wanted ? t('Nettoyage planifié activé.', 'Scheduled cleanup enabled.') : t('Nettoyage planifié désactivé.', 'Scheduled cleanup disabled.'));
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
      const text = t(`Les fichiers non modifiés depuis ${labelOf(CLEAN_AGE, value)} seront supprimés aussi, définitivement.${preview ? ` ${previewSummary(preview)}` : ''}`, `Files not modified for ${labelOf(CLEAN_AGE, value)} will also be deleted, permanently.${preview ? ` ${previewSummary(preview)}` : ''}`);
      if (!(await cfg.confirm(text, preview ? previewLines(preview) : []))) {
        cleanDraft = before;
        render();
        return;
      }
    }
    try {
      await cfg.invoke('watch_set_cleanup', { enabled: true, everyMinutes: cleanDraft.every, olderThanHours: cleanDraft.age });
      cfg.announce(t('Réglage du nettoyage enregistré.', 'Cleanup setting saved.'));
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
    const message = t(`Supprimer maintenant, définitivement (sans corbeille), les fichiers temporaires non modifiés depuis ${labelOf(CLEAN_AGE, age)} ? ${previewSummary(preview)}`, `Permanently delete now (bypassing the recycle bin) the temporary files not modified for ${labelOf(CLEAN_AGE, age)}? ${previewSummary(preview)}`);
    if (cfg.confirm && !(await cfg.confirm(message, previewLines(preview)))) return;
    await act('watch_cleanup_now', { olderThanHours: age }, t('Nettoyage lancé.', 'Cleanup started.'));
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
      el('h3', { id: 'clean-preview-title', text: t(`Fichiers temporaires non modifiés depuis ${labelOf(CLEAN_AGE, age)}`, `Temporary files not modified for ${labelOf(CLEAN_AGE, age)}`) }),
      el('ul', { class: 'clean-preview', id: 'clean-preview' }, ...previewLines(preview).map((line) => el('li', { text: line }))),
      el('p', { class: 'confirm-hint', text: t(`${previewSummary(preview)} Rien n’est supprimé : c’est un aperçu.`, `${previewSummary(preview)} Nothing is deleted: this is a preview.`) }),
      el('div', { class: 'confirm-buttons' }, el('button', { type: 'button', class: 'btn btn-primary', id: 'clean-preview-close', text: t('Fermer', 'Close'), onclick: close })),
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
    if (view.cleaning) lines.push(t('Nettoyage en cours…', 'Cleanup in progress…'));
    else if (enabled) lines.push(t(`Prochain nettoyage : ${until(c.next_run)}.`, `Next cleanup: ${until(c.next_run)}.`));
    else lines.push(t('Désactivé : rien n’est supprimé tout seul.', 'Off: nothing is deleted on its own.'));
    if (c && c.last_run) lines.push(t(`Dernier nettoyage ${ago(c.last_run)} : ${c.last_message}`, `Last cleanup ${ago(c.last_run)}: ${c.last_message}`));
    return el(
      'section',
      { class: 'tile watch-options', 'aria-labelledby': 'watch-clean-title' },
      el('h2', { class: 'tile-title', id: 'watch-clean-title', text: t('Nettoyage planifié', 'Scheduled cleanup') }),
      el('label', { class: 'watch-check', for: 'cleanup-enabled' }, check, el('span', { text: t('Nettoyer automatiquement les fichiers temporaires', 'Automatically clean the temporary files') })),
      el(
        'div',
        { class: 'clean-fields' },
        el('div', {}, el('label', { for: 'cleanup-every', class: 'password-label', text: t('Fréquence', 'Frequency') }), every),
        el('div', {}, el('label', { for: 'cleanup-age', class: 'password-label', text: t('Fichiers non modifiés depuis', 'Files not modified for') }), age),
      ),
      el('div', { class: `clean-state${c && c.last_run && !c.last_ok ? ' is-failed' : ''}`, id: 'cleanup-state' }, ...lines.map((line) => el('p', { class: 'watch-state', text: line }))),
      el(
        'div',
        { class: 'watch-buttons' },
        el('button', { type: 'button', class: 'btn btn-ghost', id: 'cleanup-preview', text: t('Voir ce qui serait nettoyé', 'See what would be cleaned'), onclick: showCleanupPreview }),
        el('button', { type: 'button', class: 'btn btn-ghost btn-danger', id: 'cleanup-now', text: t('Nettoyer maintenant', 'Clean now'), disabled: view.cleaning, onclick: cleanNow }),
      ),
      el('p', { class: 'tile-note', text: t('Les fichiers sont supprimés définitivement, sans passer par la corbeille. Seuls les dossiers de fichiers temporaires et de caches de l’outil « Nettoyeur de fichiers temporaires » sont concernés (le dossier des fichiers récents n’en fait jamais partie). Le nettoyage ne tourne que tant que Multitool est ouvert.', 'Files are permanently deleted, without going through the recycle bin. Only the temporary-file and cache folders of the “Temporary files cleaner” tool are concerned (the recent-files folder is never part of it). Cleanup only runs while Multitool is open.') }),
    );
  }

  function render() {
    if (!root) return;
    const background = el('input', { type: 'checkbox', id: 'watch-background', onchange: (event) => toggleBackground(event.target) });
    background.checked = view.background;
    const active = view.watches.filter((w) => w.enabled).length;
    const note = view.background
      ? view.tray
        ? t('Fermer la fenêtre la cache : les surveillances actives et le nettoyage planifié continuent. Pour rouvrir ou quitter : icône de Multitool dans la zone de notification.', 'Closing the window hides it: active watches and scheduled cleanup keep running. To reopen or quit: Multitool icon in the notification area.')
        : t('Réglage actif, mais l’icône de la zone de notification n’a pas pu être créée : la fenêtre se ferme normalement.', 'Setting active, but the notification-area icon could not be created: the window closes normally.')
      : t('Désactivé : les surveillances et le nettoyage planifié tournent tant que Multitool est ouvert (fenêtre réduite comprise) ; fermer la fenêtre les arrête.', 'Off: watches and scheduled cleanup run as long as Multitool is open (minimized window included); closing the window stops them.');

    root.replaceChildren(
      el(
        'header',
        { class: 'dash-head' },
        el(
          'div',
          {},
          el('h1', { class: 'dash-title', id: 'watch-title', text: t('Surveillances', 'Watches') }),
          el('p', { class: 'dash-subtitle', text: t('Multitool relance un outil à intervalle régulier et vous prévient quand quelque chose change. Pour en ajouter une : ouvrez un outil, réglez-le, puis « Surveiller… ».', 'Multitool reruns a tool at regular intervals and warns you when something changes. To add one: open a tool, set it up, then “Watch…”.') }),
        ),
      ),
      el(
        'section',
        { class: 'tile watch-options', 'aria-labelledby': 'watch-bg-title' },
        el('h2', { class: 'tile-title', id: 'watch-bg-title', text: t('Arrière-plan', 'Background') }),
        el('label', { class: 'watch-check', for: 'watch-background' }, background, el('span', { text: t('Continuer dans la zone de notification quand je ferme la fenêtre', 'Keep running in the notification area when I close the window') })),
        el('p', { class: 'tile-note', id: 'watch-background-note', text: note }),
      ),
      cleanupTile(),
      el(
        'section',
        { class: 'tile', 'aria-labelledby': 'watch-list-title' },
        el('h2', { class: 'tile-title', id: 'watch-list-title', text: t(`Surveillances actives : ${active} sur ${view.watches.length}`, `Active watches: ${active} of ${view.watches.length}`) }),
        view.watches.length
          ? el('ul', { class: 'watch-list', id: 'watch-list' }, ...view.watches.map(watchRow))
          : el('p', { class: 'tile-note', id: 'watch-empty', text: t('Aucune surveillance pour le moment. Ouvrez un outil de réseau, de sécurité ou de système, réglez-le, puis cliquez sur « Surveiller… » à côté de « Exécuter ».', 'No watch yet. Open a network, security or system tool, set it up, then click “Watch…” next to “Run”.') }),
      ),
      el(
        'section',
        { class: 'tile', 'aria-labelledby': 'watch-alerts-title' },
        el(
          'div',
          { class: 'watch-alerts-head' },
          el('h2', { class: 'tile-title', id: 'watch-alerts-title', text: t('Alertes récentes', 'Recent alerts') }),
          view.alerts.length ? el('button', { type: 'button', class: 'btn btn-ghost', id: 'watch-clear', text: t('Effacer', 'Clear'), onclick: () => act('watch_clear_alerts', {}, t('Alertes effacées.', 'Alerts cleared.')) }) : null,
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
          : el('p', { class: 'tile-note', text: t('Aucune alerte pour le moment.', 'No alert yet.') }),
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
      const word = el('input', { type: 'text', id: 'watch-word', class: 'prompt-input', maxlength: '60', placeholder: t('ex. expire', 'e.g. expires'), autocomplete: 'off' });
      const wordRow = el('div', { hidden: true }, el('label', { for: 'watch-word', class: 'password-label', text: t('Mot ou phrase à surveiller', 'Word or phrase to watch') }), word);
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
        cfg.announce(t('Surveillance ajoutée.', 'Watch added.'));
        cfg.notify(t('Surveillance ajoutée : la première exécution sert de référence, les alertes viennent ensuite. Elle est dans « Surveillances » (menu de gauche).', 'Watch added: the first run is the reference, alerts come after. It is under “Watches” (left menu).'));
        reload();
      };
      dialog.append(
        el(
          'form',
          { onsubmit: submit },
          el('h3', { id: 'watch-dialog-title', text: t(`Surveiller « ${utility.name} »`, `Watch “${utility.name}”`) }),
          label ? el('p', { class: 'watch-label', text: label }) : null,
          el('label', { for: 'watch-every', class: 'password-label', text: t('Relancer toutes les', 'Rerun every') }),
          every,
          el('label', { for: 'watch-rule', class: 'password-label', text: t('Prévenir quand', 'Warn when') }),
          rule,
          wordRow,
          hint,
          el('p', { class: 'confirm-hint', text: t('Multitool relance l’outil avec ces réglages, sans rien modifier. La première exécution sert de référence : seuls les changements suivants déclenchent une alerte.', 'Multitool reruns the tool with these settings, without changing anything. The first run is the reference: only later changes trigger an alert.') }),
          problem,
          el(
            'div',
            { class: 'confirm-buttons' },
            el('button', { type: 'button', class: 'btn', id: 'watch-cancel', text: t('Annuler', 'Cancel'), onclick: () => finish(false) }),
            el('button', { type: 'submit', class: 'btn btn-primary', id: 'watch-submit', text: t('Surveiller', 'Watch') }),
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
        cfg.notify(alert.watch ? t(`Surveillance « ${alert.title} » : ${alert.message}`, `Watch “${alert.title}”: ${alert.message}`) : `${alert.title} : ${alert.message}`);
        reload();
      });
    }
    reload();
  }

  window.MultitoolWatch = { configure, show, hide, openAdd, reload, isVisible: () => visible };
})();
