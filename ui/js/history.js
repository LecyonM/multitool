/* Historique conservé entre deux lancements, et comparaison de deux résultats du même outil.
   Rien n'est envoyé nulle part : les relevés restent dans le stockage local de l'application.
   Trois modes au choix de l'utilisateur :
   - « plain »     (par défaut) : relevés gardés en clair, 5 par outil ;
   - « encrypted » : relevés chiffrés (AES-GCM 256, clé dérivée du mot de passe par PBKDF2-SHA-256) ; le mot de passe
                     n'est enregistré nulle part, seule une vérification chiffrée l'est ;
   - « off »       : rien n'est conservé (les relevés de la session restent en mémoire). */
(function () {
  'use strict';

  const { t } = window.MultitoolI18n;

  const KEEP = 5; // relevés gardés par outil
  const MAX_ENTRY_CHARS = 250000; // au-delà, le relevé n'est pas conservé (capture de paquets, gros inventaires…)
  const PREFIX = 'multitool.hist.';
  const MODE_KEY = 'multitool.histmode'; // hors de PREFIX : jamais confondu avec l'identifiant d'un outil
  const META_KEY = 'multitool.histcrypto'; // sel, nombre d'itérations et vérification du mot de passe
  const LIST_LIMIT = 80; // lignes détaillées affichées par catégorie de différence
  const ITERATIONS = 600000; // PBKDF2 (recommandation OWASP pour SHA-256)
  const MIN_PASSWORD = 8;
  const MAGIC = 'enc1:';
  const CHECK_TEXT = 'multitool-history-v1';
  const MODES = ['plain', 'encrypted', 'off'];

  const subtle = window.crypto && window.crypto.subtle ? window.crypto.subtle : null;
  const encoder = new TextEncoder();
  const decoder = new TextDecoder();

  let mode = 'plain';
  let key = null; // clé AES, une fois le mot de passe saisi (mode chiffré)
  const cache = new Map(); // mode chiffré : identifiant d'outil -> relevés déchiffrés
  let queue = Promise.resolve(); // les écritures chiffrées se font l'une après l'autre

  /* ---------- Stockage local (jamais d'exception vers l'appelant) ---------- */

  const store = {
    get(name) {
      try {
        return localStorage.getItem(name);
      } catch {
        return null;
      }
    },
    set(name, value) {
      try {
        localStorage.setItem(name, value);
        return true;
      } catch {
        return false; // stockage plein ou indisponible : l'historique de session reste utilisable
      }
    },
    del(name) {
      try {
        localStorage.removeItem(name);
      } catch {
        /* rien à supprimer */
      }
    },
    ids() {
      const ids = [];
      try {
        for (let i = 0; i < localStorage.length; i += 1) {
          const name = localStorage.key(i);
          if (name && name.startsWith(PREFIX)) ids.push(name.slice(PREFIX.length));
        }
      } catch {
        /* stockage indisponible */
      }
      return ids;
    },
  };

  /* ---------- Chiffrement ---------- */

  const toBase64 = (bytes) => {
    let text = '';
    for (let i = 0; i < bytes.length; i += 0x8000) text += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
    return btoa(text);
  };
  const fromBase64 = (text) => Uint8Array.from(atob(text), (c) => c.charCodeAt(0));

  async function deriveKey(password, salt, iterations) {
    const base = await subtle.importKey('raw', encoder.encode(password), 'PBKDF2', false, ['deriveKey']);
    return subtle.deriveKey({ name: 'PBKDF2', salt, iterations, hash: 'SHA-256' }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  }

  /** Chiffre `text` ; `aad` lie le texte chiffré à sa place (un relevé d'un outil ne peut pas être glissé dans un autre). */
  async function seal(aesKey, aad, text) {
    const iv = window.crypto.getRandomValues(new Uint8Array(12));
    const data = await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: encoder.encode(aad) }, aesKey, encoder.encode(text));
    return `${MAGIC}${toBase64(iv)}:${toBase64(new Uint8Array(data))}`;
  }

  async function unseal(aesKey, aad, packed) {
    if (typeof packed !== 'string' || !packed.startsWith(MAGIC)) throw new Error('format');
    const [iv, data] = packed.slice(MAGIC.length).split(':');
    const clear = await subtle.decrypt({ name: 'AES-GCM', iv: fromBase64(iv), additionalData: encoder.encode(aad) }, aesKey, fromBase64(data));
    return decoder.decode(clear);
  }

  function readMeta() {
    try {
      const meta = JSON.parse(store.get(META_KEY));
      if (meta && meta.v === 1 && typeof meta.salt === 'string' && typeof meta.check === 'string' && Number.isInteger(meta.iter) && meta.iter > 0) return meta;
    } catch {
      /* absente ou abîmée */
    }
    return null;
  }

  /** Clé issue du mot de passe, après vérification : lève « wrong-password » s'il n'est pas le bon. */
  async function keyFor(password) {
    const meta = readMeta();
    if (!meta) throw new Error('no-meta');
    const aesKey = await deriveKey(password, fromBase64(meta.salt), meta.iter);
    try {
      if ((await unseal(aesKey, 'check', meta.check)) !== CHECK_TEXT) throw new Error('check');
    } catch {
      throw new Error('wrong-password');
    }
    return aesKey;
  }

  function checkPassword(password) {
    if (typeof password !== 'string' || password.length < MIN_PASSWORD) throw new Error('short-password');
  }

  /** Écrit la liste chiffrée d'un outil ; si la place manque, les relevés les plus anciens sont abandonnés. */
  async function writeSealed(aesKey, id, list) {
    const kept = list.slice();
    for (;;) {
      if (store.set(PREFIX + id, await seal(aesKey, `list:${id}`, JSON.stringify(kept))) || !kept.length) return;
      kept.pop();
    }
  }

  /** Nouvelle clé (nouveau sel) pour `password`, puis toutes les listes de `lists` réécrites chiffrées. */
  async function startEncryption(password, lists) {
    const salt = window.crypto.getRandomValues(new Uint8Array(16));
    const aesKey = await deriveKey(password, salt, ITERATIONS);
    const meta = { v: 1, iter: ITERATIONS, salt: toBase64(salt), check: await seal(aesKey, 'check', CHECK_TEXT) };
    for (const [id, list] of lists) await writeSealed(aesKey, id, list);
    for (const id of store.ids()) if (!lists.has(id)) store.del(PREFIX + id); // illisibles avec la nouvelle clé : abandonnés
    store.set(META_KEY, JSON.stringify(meta));
    key = aesKey;
    cache.clear();
    for (const [id, list] of lists) cache.set(id, list);
  }

  /* ---------- Listes de relevés ---------- */

  function readPlain(id) {
    try {
      const raw = store.get(PREFIX + id);
      const list = raw ? JSON.parse(raw) : [];
      return Array.isArray(list) ? list : [];
    } catch {
      return []; // contenu chiffré ou abîmé
    }
  }

  function writePlain(id, list) {
    return store.set(PREFIX + id, JSON.stringify(list));
  }

  function wipeLists() {
    for (const id of store.ids()) store.del(PREFIX + id);
  }

  function readMode() {
    const saved = store.get(MODE_KEY);
    return MODES.includes(saved) ? saved : 'plain';
  }
  mode = readMode();

  /* ---------- Interface du module ---------- */

  /** Où en est l'historique : mode, verrouillé (mot de passe à saisir), chiffrement disponible. */
  function status() {
    return { mode, locked: mode === 'encrypted' && !key, canEncrypt: Boolean(subtle), minPassword: MIN_PASSWORD };
  }

  /** Mode chiffré : déchiffre tous les relevés avec le mot de passe. Lève « wrong-password » s'il est faux. */
  async function unlock(password) {
    if (mode !== 'encrypted') return;
    await queue;
    const aesKey = await keyFor(password);
    const lists = new Map();
    for (const id of store.ids()) {
      try {
        const list = JSON.parse(await unseal(aesKey, `list:${id}`, store.get(PREFIX + id)));
        if (Array.isArray(list)) lists.set(id, list);
      } catch {
        /* relevé abîmé : ignoré, les autres restent lisibles */
      }
    }
    key = aesKey;
    cache.clear();
    for (const [id, list] of lists) cache.set(id, list);
  }

  /** Relevés enregistrés d'un outil, le plus récent en premier. */
  function load(id) {
    let list = [];
    if (mode === 'plain') list = readPlain(id);
    else if (mode === 'encrypted' && key) list = cache.get(id) || [];
    return list
      .filter((e) => e && e.at && e.output)
      .map((e) => ({ name: e.name, params: e.params || [], at: new Date(e.at), output: e.output, restored: true }));
  }

  /** Les aperçus d'images ne vont jamais dans l'historique : lourds, et ce sont les photos de l'utilisateur. */
  function withoutPictures(output) {
    if (!output || !output.pictures) return output;
    const { pictures, ...rest } = output;
    return rest;
  }

  /** Ajoute un relevé ; renvoie false s'il n'est pas conservé (trop gros, mode « off » ou historique verrouillé). */
  function save(id, entry) {
    if (mode === 'off' || (mode === 'encrypted' && !key)) return false;
    const stored = { name: entry.name, params: entry.params, at: entry.at.toISOString(), output: withoutPictures(entry.output) };
    if (JSON.stringify(stored).length > MAX_ENTRY_CHARS) return false;
    if (mode === 'plain') {
      const list = readPlain(id);
      list.unshift(stored);
      list.length = Math.min(list.length, KEEP);
      while (list.length && !writePlain(id, list)) list.pop(); // place insuffisante : on abandonne les plus anciens
      return true;
    }
    const list = (cache.get(id) || []).slice();
    list.unshift(stored);
    list.length = Math.min(list.length, KEEP);
    cache.set(id, list);
    const aesKey = key;
    queue = queue
      .then(() => (key === aesKey ? writeSealed(aesKey, id, list) : undefined))
      .catch(() => {});
    return true;
  }

  /**
   * Change de mode. Vers « encrypted » : le mot de passe est obligatoire (8 caractères au moins) et les relevés
   * conservés en clair sont chiffrés. Depuis « encrypted » : l'historique doit être déverrouillé ; il est réécrit en clair.
   * Vers « off » : les relevés conservés sont effacés.
   */
  async function setMode(next, password) {
    if (!MODES.includes(next)) throw new Error('mode');
    await queue;
    if (next === mode) return;
    if (mode === 'encrypted' && !key) throw new Error('locked');
    if (next === 'encrypted') {
      if (!subtle) throw new Error('unsupported');
      checkPassword(password);
      const lists = new Map();
      if (mode === 'plain') for (const id of store.ids()) lists.set(id, readPlain(id));
      await startEncryption(password, lists);
    } else if (next === 'plain') {
      if (mode === 'encrypted') {
        wipeLists();
        for (const [id, list] of cache) writePlain(id, list);
        store.del(META_KEY);
        key = null;
        cache.clear();
      }
    } else {
      wipeLists();
      store.del(META_KEY);
      key = null;
      cache.clear();
    }
    mode = next;
    store.set(MODE_KEY, next);
  }

  /** Mode chiffré : remplace le mot de passe (l'ancien doit être juste). */
  async function changePassword(oldPassword, newPassword) {
    if (mode !== 'encrypted' || !key) throw new Error('locked');
    await queue;
    await keyFor(oldPassword);
    checkPassword(newPassword);
    await startEncryption(newPassword, new Map(cache));
  }

  /**
   * Efface tous les relevés conservés. Le mode reste le même, sauf si l'historique chiffré est verrouillé (mot de passe oublié) :
   * il ne peut plus être lu, il repasse alors au mode par défaut.
   */
  async function clear() {
    await queue;
    wipeLists();
    cache.clear();
    if (mode === 'encrypted' && !key) {
      store.del(META_KEY);
      mode = 'plain';
      store.set(MODE_KEY, mode);
    }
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
          if (cell !== old[i]) cells.push({ column: columns[i] || t(`Colonne ${i + 1}`, `Column ${i + 1}`), before: old[i], after: cell });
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
      const d = diffRows([t('Élément', 'Item'), t('Valeur', 'Value')], bTable.map((e) => [e.label, e.value]), aTable.map((e) => [e.label, e.value]));
      sections.push({ title: t('Récapitulatif', 'Summary'), columns: [t('Élément', 'Item'), t('Valeur', 'Value')], ...d });
    }
    const grid = (g) => (g ? { columns: g.columns, rows: g.rows } : null);
    const bGrid = grid(before.grid) || grid(before.selection && { columns: before.selection.columns, rows: before.selection.rows.map((r) => r.cells) });
    const aGrid = grid(after.grid) || grid(after.selection && { columns: after.selection.columns, rows: after.selection.rows.map((r) => r.cells) });
    if (bGrid || aGrid) {
      const columns = (aGrid || bGrid).columns;
      const d = diffRows(columns, bGrid ? bGrid.rows : [], aGrid ? aGrid.rows : []);
      sections.push({ title: t('Tableau', 'Table'), columns, ...d });
    }
    if (!sections.length) {
      const oldLines = new Set((before.text || '').split('\n').map((l) => l.trim()).filter(Boolean));
      const newLines = new Set((after.text || '').split('\n').map((l) => l.trim()).filter(Boolean));
      sections.push({
        title: t('Texte', 'Text'),
        columns: [t('Ligne', 'Row')],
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
    if (sum('added')) parts.push(t(`${sum('added')} ajouté${sum('added') > 1 ? 's' : ''}`, `${sum('added')} added`));
    if (sum('removed')) parts.push(`${sum('removed')} disparu${sum('removed') > 1 ? 's' : ''}`);
    if (sum('changed')) parts.push(t(`${sum('changed')} modifié${sum('changed') > 1 ? 's' : ''}`, `${sum('changed')} changed`));
    return parts.length ? parts.join(', ') : t('aucune différence', 'no difference');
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
    box.setAttribute('aria-label', t('Comparaison avec le relevé précédent', 'Comparison with the previous reading'));
    box.append(el('h3', 'diff-title', t(`Depuis ${label} : ${summaryText(result)}`, `Since ${label}: ${summaryText(result)}`)));
    if (!result.total) {
      box.append(el('p', 'diff-none', t('Rien n’a changé entre les deux relevés.', 'Nothing changed between the two readings.')));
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
      section.added.forEach((r) => push('added', '+', t('Nouveau', 'New'), describeRow(r)));
      section.removed.forEach((r) => push('removed', '−', t('Disparu', 'Gone'), describeRow(r)));
      section.changed.forEach((c) => push('changed', '~', t('Modifié', 'Changed'), t(`${c.key} : ${c.cells.map((x) => `${x.column} « ${x.before} » → « ${x.after} »`).join(' ; ')}`, `${c.key}: ${c.cells.map((x) => `${x.column} “${x.before}” → “${x.after}”`).join('; ')}`)));
      const total = section.added.length + section.removed.length + section.changed.length;
      if (result.sections.length > 1) box.append(el('h4', 'diff-section', section.title));
      box.append(list);
      if (total > LIST_LIMIT) box.append(el('p', 'diff-more', t(`… et ${total - LIST_LIMIT} autres différences (exportez le résultat pour tout voir).`, `… and ${total - LIST_LIMIT} more differences (export the result to see everything).`)));
    }
    return box;
  }

  window.MultitoolHistory = { load, save, status, unlock, setMode, changePassword, clear, diff, render, summaryText };
})();
