/* Fabrique la capture d'une aide à partir de la page affichée (voir docs/developpement.md, « Captures des aides »).
   À exécuter dans la fenêtre de Multitool, l'exemple de la fiche une fois lancé : `helpShot()` renvoie l'objet à enregistrer
   dans ui/help/shot/<id>.json. Ne garde que ce qui se voit : ni élément masqué, ni ligne sous la limite de hauteur. */
function helpShot({ maxHeight = 1500 } = {}) {
  const main = document.getElementById('main');
  const area = main.getBoundingClientRect();
  const bottom = area.top + maxHeight;
  const DROP = /^(on|aria-(?!current|expanded|pressed|selected)|data-(en|key|tool|family)|role$|title$|for$|name$|href$|tabindex$|autocomplete$|spellcheck$|novalidate$|focusable$|alt$|loading$|inputmode$|maxlength$|required$|step$|pattern$|draggable$|list$|xmlns)/;
  // Carte du monde : ne garder d'un tracé que les morceaux qui touchent la partie visible (`view` : gauche, haut, droite, bas),
  // avec juste assez de précision pour l'écran. Sinon une seule capture pèserait près d'un mégaoctet.
  function visiblePath(d, view) {
    if (d.length < 4000 || /[^MLZz\d\s,.eE-]/.test(d)) return round(d);
    const kept = [];
    for (const piece of d.split(/(?=M)/)) {
      const points = [...piece.matchAll(/(-?[\d.]+)[\s,]+(-?[\d.]+)/g)].map((m) => [Number(m[1]), Number(m[2])]);
      const xs = points.map((p) => p[0]);
      const ys = points.map((p) => p[1]);
      if (Math.max(...xs) < view[0] || Math.min(...xs) > view[2] || Math.max(...ys) < view[1] || Math.min(...ys) > view[3]) continue;
      const fine = (view[2] - view[0]) / 1400;
      const digits = Math.max(0, Math.ceil(-Math.log10(fine)));
      let last = null;
      const thin = points.filter((p, i) => {
        if (last && i < points.length - 1 && Math.hypot(p[0] - last[0], p[1] - last[1]) < fine) return false;
        last = p;
        return true;
      });
      if (thin.length > 1) kept.push(`M${thin.map((p) => p.map((n) => Number(n.toFixed(digits))).join(' ')).join('L')}${/z\s*$/i.test(piece) ? 'Z' : ''}`);
    }
    return kept.join('');
  }
  /** Partie visible d'un dessin, dans les unités de l'élément. */
  function viewOf(node) {
    const box = node.ownerSVGElement.getBoundingClientRect();
    const back = node.getScreenCTM().inverse();
    const a = new DOMPoint(box.left, box.top).matrixTransform(back);
    const b = new DOMPoint(box.right, box.bottom).matrixTransform(back);
    const margin = (b.x - a.x) / 20;
    return [a.x - margin, a.y - margin, b.x + margin, b.y + margin];
  }

  const round = (d) => d.replace(/-?\d*\.\d+/g, (n) => String(Math.round(Number(n) * 100) / 100));

  function read(node, clip, svg, from = -Infinity) {
    if (node.nodeType === Node.TEXT_NODE) {
      // Un texte mis en forme (journal, tableau en texte) garde ses espaces et ses retours à la ligne.
      if (!svg && getComputedStyle(node.parentElement).whiteSpace.startsWith('pre')) {
        const place = document.createRange();
        place.selectNodeContents(node);
        const { top, height } = place.getBoundingClientRect();
        const lines = node.data.split('\n');
        // Un long texte est coupé un peu sous la limite : ce qui ne se voit pas n'a rien à faire dans le fichier.
        const seen = Math.ceil((lines.length * (Math.min(clip, bottom) - top)) / Math.max(height, 1)) + 4;
        return seen < lines.length ? lines.slice(0, Math.max(seen, 1)).join('\n') : node.data;
      }
      return node.data.trim() ? node.data.replace(/\s+/g, ' ') : ' ';
    }
    if (node.nodeType !== Node.ELEMENT_NODE || node.matches('.guided-tip, script, datalist')) return null;
    const tag = node.localName;
    const box = node.getBoundingClientRect();
    if (node.getAttribute('display') === 'none') return null;
    // Tableau que l'on a fait défiler : les lignes passées au-dessus ne se voient plus.
    if (tag === 'tr' && box.bottom <= from && node.closest('tbody')) return null;
    if (tag !== 'option' && tag !== 'br' && !svg) {
      const style = getComputedStyle(node);
      if (style.display === 'none') return null;
      // Sous la limite, ou hors de la partie visible d'un tableau qui défile.
      if (style.display !== 'contents' && box.top >= Math.min(clip, bottom)) return null;
    }
    const attributes = {};
    for (const { name, value } of node.attributes) {
      if (DROP.test(name) || name === 'display') continue;
      attributes[name] = name === 'd' ? visiblePath(value, viewOf(node)) : name === 'points' ? round(value) : value;
    }
    if (svg && attributes.d === '') return null;
    if (tag === 'input' && !['checkbox', 'radio'].includes(node.type)) attributes.value = node.value;
    if (tag === 'input') node.checked ? (attributes.checked = '') : delete attributes.checked;
    if (tag === 'option') node.selected ? (attributes.selected = '') : delete attributes.selected;
    if (tag === 'textarea') attributes.style = `${attributes.style || ''};height:${node.offsetHeight}px`;
    let inner = clip;
    let start = from;
    if (!svg && /(auto|scroll|hidden)/.test(getComputedStyle(node).overflowY) && node !== main) {
      inner = Math.min(clip, box.bottom + 40);
      const head = node.querySelector('thead');
      if (node.scrollTop > 0) start = box.top + (head ? head.getBoundingClientRect().height : 0);
    }
    let children = tag === 'select' ? [...node.options].filter((o) => o.selected || node.options.length <= 20) : tag === 'textarea' ? [] : [...node.childNodes];
    children = children.map((child) => read(child, inner, svg || tag === 'svg', start)).filter((child) => child !== null && child !== '');
    // Les blancs au bord d'un élément ou entre deux blocs ne se voient pas.
    if (!getComputedStyle(node).whiteSpace.startsWith('pre')) {
      while (children[0] === ' ') children.shift();
      while (children[children.length - 1] === ' ') children.pop();
    }
    if (tag === 'textarea') children = node.value ? [node.value] : [];
    return [tag, Object.keys(attributes).length ? attributes : 0, ...children];
  }

  return { window: innerWidth, left: Math.round(area.left), width: Math.round(area.width), height: maxHeight, page: read(document.getElementById('utility-panel'), Infinity, false) };
}
