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
  let view = { background: false, tray: false, watches: [], alerts: [] };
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

  function render() {
    if (!root) return;
    const background = el('input', { type: 'checkbox', id: 'watch-background', onchange: (event) => toggleBackground(event.target) });
    background.checked = view.background;
    const active = view.watches.filter((w) => w.enabled).length;
    const note = view.background
      ? view.tray
        ? 'Fermer la fenêtre la cache : les surveillances actives continuent. Pour rouvrir ou quitter : icône de Multitool dans la zone de notification.'
        : 'Réglage actif, mais l’icône de la zone de notification n’a pas pu être créée : la fenêtre se ferme normalement.'
      : 'Désactivé : les surveillances tournent tant que Multitool est ouvert (fenêtre réduite comprise) ; fermer la fenêtre les arrête.';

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
        cfg.notify(`Surveillance « ${alert.title} » : ${alert.message}`);
        reload();
      });
    }
    reload();
  }

  window.MultitoolWatch = { configure, show, hide, openAdd, reload, isVisible: () => visible };
})();
