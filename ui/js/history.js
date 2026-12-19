/* Historique conservé entre deux lancements, et comparaison de deux résultats du même outil.
   Rien n'est envoyé nulle part : les relevés restent dans le stockage local de l'application. */
(function () {
  'use strict';

  const KEEP = 5; // relevés gardés par outil
  const MAX_ENTRY_CHARS = 250000; // au-delà, le relevé n'est pas conservé (capture de paquets, gros inventaires…)
  const PREFIX = 'multitool.hist.';
  const LIST_LIMIT = 80; // lignes détaillées affichées par catégorie de différence

  function read(id) {
    try {
      const raw = localStorage.getItem(PREFIX + id);
      const list = raw ? JSON.parse(raw) : [];
      return Array.isArray(list) ? list : [];
    } catch {
      return [];
    }
  }

  function write(id, list) {
    try {
      localStorage.setItem(PREFIX + id, JSON.stringify(list));
      return true;
    } catch {
      return false; // stockage plein ou indisponible : l'historique de session reste utilisable
    }
  }

  /** Relevés enregistrés d'un outil, le plus récent en premier. */
  function load(id) {
    return read(id)
      .filter((e) => e && e.at && e.output)
      .map((e) => ({ name: e.name, params: e.params || [], at: new Date(e.at), output: e.output, restored: true }));
  }

  /** Ajoute un relevé ; renvoie false s'il est trop gros pour être gardé. */
  function save(id, entry) {
    const stored = { name: entry.name, params: entry.params, at: entry.at.toISOString(), output: entry.output };
    if (JSON.stringify(stored).length > MAX_ENTRY_CHARS) return false;
    const list = read(id);
    list.unshift(stored);
    list.length = Math.min(list.length, KEEP);
    while (list.length && !write(id, list)) list.pop(); // place insuffisante : on abandonne les plus anciens
    return true;
  }

  /* ---------- Comparaison ---------- */

  const rowKeyColumns = (columns) => (columns.length ? 0 : -1);

  /** Compare deux tableaux : clé = première colonne si elle est unique dans les deux, sinon ligne entière. */
  function diffRows(columns, before, after) {
    const keyIndex = rowKeyColumns(columns);
    const unique = (rows) => new Set(rows.map((r) => r[keyIndex])).size === rows.length;
    const byKey = keyIndex >= 0 && unique(before) && unique(after);
    const keyOf = (row) => (byKey ? row[keyIndex] : row.join('\u0001'));
    const oldMap = new Map(before.map((r) => [keyOf(r), r]));
    const newMap = new Map(after.map((r) => [keyOf(r), r]));
    const added = [];
    const removed = [];
    const changed = [];
    for (const [key, row] of newMap) {
      if (!oldMap.has(key)) added.push(row);
      else if (byKey) {
        const old = oldMap.get(key);
        const cells = [];
        row.forEach((cell, i) => {
          if (cell !== old[i]) cells.push({ column: columns[i] || `Colonne ${i + 1}`, before: old[i], after: cell });
        });
        if (cells.length) changed.push({ key, cells });
      }
    }
    for (const [key, row] of oldMap) if (!newMap.has(key)) removed.push(row);
    return { added, removed, changed, byKey };
  }

  /** Différences entre deux résultats d'un même outil. */
  function diff(before, after) {
    const sections = [];
    const bTable = before.table || [];
    const aTable = after.table || [];
    if (bTable.length || aTable.length) {
      const d = diffRows(['Élément', 'Valeur'], bTable.map((e) => [e.label, e.value]), aTable.map((e) => [e.label, e.value]));
      sections.push({ title: 'Récapitulatif', columns: ['Élément', 'Valeur'], ...d });
    }
    const grid = (g) => (g ? { columns: g.columns, rows: g.rows } : null);
    const bGrid = grid(before.grid) || grid(before.selection && { columns: before.selection.columns, rows: before.selection.rows.map((r) => r.cells) });
    const aGrid = grid(after.grid) || grid(after.selection && { columns: after.selection.columns, rows: after.selection.rows.map((r) => r.cells) });
    if (bGrid || aGrid) {
      const columns = (aGrid || bGrid).columns;
      const d = diffRows(columns, bGrid ? bGrid.rows : [], aGrid ? aGrid.rows : []);
      sections.push({ title: 'Tableau', columns, ...d });
    }
    if (!sections.length) {
      const oldLines = new Set((before.text || '').split('\n').map((l) => l.trim()).filter(Boolean));
      const newLines = new Set((after.text || '').split('\n').map((l) => l.trim()).filter(Boolean));
      sections.push({
        title: 'Texte',
        columns: ['Ligne'],
        added: [...newLines].filter((l) => !oldLines.has(l)).map((l) => [l]),
        removed: [...oldLines].filter((l) => !newLines.has(l)).map((l) => [l]),
        changed: [],
        byKey: false,
      });
    }
    const total = sections.reduce((n, s) => n + s.added.length + s.removed.length + s.changed.length, 0);
    return { sections, total };
  }

  function summaryText(result) {
    const sum = (field) => result.sections.reduce((n, s) => n + s[field].length, 0);
    const parts = [];
    if (sum('added')) parts.push(`${sum('added')} ajouté${sum('added') > 1 ? 's' : ''}`);
    if (sum('removed')) parts.push(`${sum('removed')} disparu${sum('removed') > 1 ? 's' : ''}`);
    if (sum('changed')) parts.push(`${sum('changed')} modifié${sum('changed') > 1 ? 's' : ''}`);
    return parts.length ? parts.join(', ') : 'aucune différence';
  }

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined) node.textContent = text;
    return node;
  }

  function describeRow(row) {
    return row.filter((c) => c !== '').join(' · ');
  }

  /** Bloc d'affichage de la comparaison (le texte « + / − / ~ » accompagne la couleur : jamais la couleur seule). */
  function render(result, label) {
    const box = el('section', 'diff-panel');
    box.setAttribute('aria-label', 'Comparaison avec le relevé précédent');
    box.append(el('h3', 'diff-title', `Depuis ${label} : ${summaryText(result)}`));
    if (!result.total) {
      box.append(el('p', 'diff-none', 'Rien n’a changé entre les deux relevés.'));
      return box;
    }
    for (const section of result.sections) {
      if (!section.added.length && !section.removed.length && !section.changed.length) continue;
      const list = el('ul', 'diff-list');
      list.setAttribute('role', 'list');
      let shown = 0;
      const push = (kind, sign, word, text) => {
        if (shown >= LIST_LIMIT) return;
        shown += 1;
        const item = el('li', `diff-item is-${kind}`);
        item.append(el('span', 'diff-sign', sign), el('span', 'diff-word', word), el('span', 'diff-text', text));
        list.append(item);
      };
      section.added.forEach((r) => push('added', '+', 'Nouveau', describeRow(r)));
      section.removed.forEach((r) => push('removed', '−', 'Disparu', describeRow(r)));
      section.changed.forEach((c) => push('changed', '~', 'Modifié', `${c.key} : ${c.cells.map((x) => `${x.column} « ${x.before} » → « ${x.after} »`).join(' ; ')}`));
      const total = section.added.length + section.removed.length + section.changed.length;
      if (result.sections.length > 1) box.append(el('h4', 'diff-section', section.title));
      box.append(list);
      if (total > LIST_LIMIT) box.append(el('p', 'diff-more', `… et ${total - LIST_LIMIT} autres différences (exportez le résultat pour tout voir).`));
    }
    return box;
  }

  window.MultitoolHistory = { load, save, diff, render, summaryText };
})();
