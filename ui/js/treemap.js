/* Carte en rectangles (« treemap ») : chaque rectangle a une surface proportionnelle à la taille de l'élément.
   Affichée sous le résultat d'un outil qui fournit `output.treemap` (Analyseur d'espace disque).
   Deux niveaux : un rectangle par élément du dossier et, à l'intérieur, son contenu direct.
   La couleur indique le type de fichier dominant ; la légende et les textes disent la même chose (jamais la couleur seule).
   Un rectangle qui porte une clé « dir:… » est un bouton : cliquer dessus ouvre ce dossier. */
(() => {
  'use strict';

  const { t } = window.MultitoolI18n;

  // Plan virtuel : les positions sont converties en pourcentages, la carte suit donc la largeur du panneau.
  const W = 1000;
  const H = 560;
  const HEAD = 30; // hauteur de l'étiquette d'un dossier qui montre son contenu
  const PAD = 3;
  const NEST_MIN = { w: 120, h: 90 }; // en dessous, le rectangle reste plein (pas de contenu à l'intérieur)

  // Teinte et saturation par type, fixes d'un affichage à l'autre (l'ordre des types change selon les tailles).
  const LOOK = {
    Vidéos: [285, 62],
    Images: [150, 58],
    Musique: [335, 62],
    'Archives et images disque': [35, 70],
    Documents: [212, 62],
    Programmes: [4, 66],
    'Code et journaux': [75, 56],
    Autres: [205, 8],
    // Noms anglais des types (le moteur les écrit dans la langue choisie).
    Videos: [285, 62],
    Music: [335, 62],
    'Archives and disc images': [35, 70],
    Programs: [4, 66],
    'Code and logs': [75, 56],
    Other: [205, 8],
  };

  function look(name, index) {
    return LOOK[name] || [(index * 47 + 20) % 360, 55];
  }

  /** Pire rapport largeur/hauteur d'une rangée de surfaces `areas` posée contre un côté de longueur `side`. */
  function worst(areas, sum, side) {
    const max = Math.max(...areas);
    const min = Math.min(...areas);
    return Math.max((side * side * max) / (sum * sum), (sum * sum) / (side * side * min));
  }

  /**
   * Disposition « squarified » : rectangles les plus proches possible du carré.
   * `items` : [{ node, value }] (value > 0, du plus grand au plus petit). Renvoie [{ node, x, y, w, h }]
   * qui remplissent exactement le rectangle donné.
   */
  function layout(items, x, y, w, h) {
    const total = items.reduce((sum, item) => sum + item.value, 0);
    if (!items.length || total <= 0 || w <= 0 || h <= 0) return [];
    const scale = (w * h) / total;
    let rest = items.map((item) => ({ node: item.node, area: item.value * scale }));
    const out = [];
    let [rx, ry, rw, rh] = [x, y, w, h];
    while (rest.length) {
      const side = Math.min(rw, rh);
      const row = [rest[0]];
      let sum = rest[0].area;
      let best = worst([sum], sum, side);
      for (let i = 1; i < rest.length; i++) {
        const nextSum = sum + rest[i].area;
        const score = worst([...row, rest[i]].map((r) => r.area), nextSum, side);
        if (score > best) break;
        row.push(rest[i]);
        sum = nextSum;
        best = score;
      }
      const last = row.length === rest.length;
      if (rw >= rh) {
        const colW = last ? rw : sum / rh;
        let cy = ry;
        row.forEach((r, i) => {
          const ch = i === row.length - 1 ? ry + rh - cy : r.area / colW;
          out.push({ node: r.node, x: rx, y: cy, w: colW, h: ch });
          cy += ch;
        });
        rx += colW;
        rw -= colW;
      } else {
        const rowH = last ? rh : sum / rw;
        let cx = rx;
        row.forEach((r, i) => {
          const cw = i === row.length - 1 ? rx + rw - cx : r.area / rowH;
          out.push({ node: r.node, x: cx, y: ry, w: cw, h: rowH });
          cx += cw;
        });
        ry += rowH;
        rh -= rowH;
      }
      rest = rest.slice(row.length);
    }
    return out;
  }

  function el(tag, attrs, text) {
    const node = document.createElement(tag);
    for (const [key, value] of Object.entries(attrs || {})) node.setAttribute(key, value);
    if (text) node.textContent = text;
    return node;
  }

  const pct = (value, total) => `${((value / total) * 100).toFixed(3)}%`;

  /** « 4,2 Go · 35,0 % · Vidéos » : la partie de l'infobulle qui suit le nom. */
  function summary(node) {
    // Le moteur écrit « nom : détail » en français et « nom: détail » en anglais.
    for (const prefix of [`${node.label} : `, `${node.label}: `]) {
      if (node.detail.startsWith(prefix)) return node.detail.slice(prefix.length);
    }
    return node.detail;
  }

  /** Un rectangle : bouton si l'élément peut s'ouvrir, simple image sinon. */
  function tile(node, box, groups, onOpen, { parent = false, label = true, small = false } = {}) {
    const [hue, sat] = look(groups[node.group], node.group);
    const openable = Boolean(node.key) && typeof onOpen === 'function';
    const style = `left:${pct(box.x, W)};top:${pct(box.y, H)};width:${pct(box.w, W)};height:${pct(box.h, H)};--h:${hue};--s:${sat}%`;
    const classes = ['treemap-tile'];
    if (parent) classes.push('is-parent');
    if (openable) classes.push('is-openable');
    if (!parent && !label) classes.push('is-bare');
    const attrs = { class: classes.join(' '), style, title: node.detail };
    let root;
    if (parent) {
      // Le dossier est un cadre ; son bouton (ou son étiquette) est la bande du haut, son contenu vient en rectangles voisins.
      root = el('div', attrs);
      const headStyle = `height:${pct(HEAD, box.h)}`;
      const head = openable
        ? el('button', { type: 'button', class: 'treemap-head', style: headStyle, 'aria-label': t(`Ouvrir ${node.detail}`, `Open ${node.detail}`) })
        : el('div', { class: 'treemap-head', style: headStyle, role: 'img', 'aria-label': node.detail });
      head.append(el('span', { class: 'treemap-name' }, node.label), el('span', { class: 'treemap-size' }, summary(node)));
      if (openable) head.addEventListener('click', () => onOpen(node.key));
      root.append(head);
      return root;
    }
    if (openable) {
      root = el('button', { ...attrs, type: 'button', 'aria-label': t(`Ouvrir ${node.detail}`, `Open ${node.detail}`) });
      root.addEventListener('click', () => onOpen(node.key));
    } else {
      root = el('div', { ...attrs, role: 'img', 'aria-label': node.detail });
    }
    if (label) {
      root.append(el('span', { class: 'treemap-name' }, node.label));
      if (!small) root.append(el('span', { class: 'treemap-size' }, summary(node)));
    }
    return root;
  }

  /** Carte complète : figure avec légende. `onOpen(clé)` est appelé au clic sur un dossier. */
  function build(map, onOpen) {
    const nodes = map.nodes.filter((node) => node.size > 0);
    const surface = el('div', { class: 'treemap-surface', role: 'group', 'aria-label': map.caption });
    const used = new Set();
    for (const top of layout(nodes.map((node) => ({ node, value: node.size })), 0, 0, W, H)) {
      used.add(top.node.group);
      const children = top.node.children.filter((child) => child.size > 0);
      const nested = children.length > 0 && top.w >= NEST_MIN.w && top.h >= NEST_MIN.h;
      if (!nested) {
        surface.append(tile(top.node, top, map.groups, onOpen, { label: top.w >= 60 && top.h >= 30, small: top.h < 52 || top.w < 90 }));
        continue;
      }
      surface.append(tile(top.node, top, map.groups, onOpen, { parent: true }));
      const inner = { x: top.x + PAD, y: top.y + HEAD, w: top.w - 2 * PAD, h: top.h - HEAD - PAD };
      for (const part of layout(children.map((node) => ({ node, value: node.size })), inner.x, inner.y, inner.w, inner.h)) {
        used.add(part.node.group);
        surface.append(tile(part.node, part, map.groups, onOpen, { label: part.w >= 70 && part.h >= 34, small: part.h < 56 || part.w < 100 }));
      }
    }

    const legend = el('ul', { class: 'treemap-legend', 'aria-label': t('Types de fichiers', 'File types') });
    [...used]
      .sort((a, b) => a - b)
      .forEach((index) => {
        const name = map.groups[index] || t('Autres', 'Other');
        const [hue, sat] = look(name, index);
        const item = el('li', { style: `--h:${hue};--s:${sat}%` });
        item.append(el('span', { class: 'treemap-swatch', 'aria-hidden': 'true' }), document.createTextNode(name));
        legend.append(item);
      });

    const figure = el('figure', { class: 'treemap' });
    const hint = onOpen ? t(' Cliquez sur un dossier pour l’ouvrir ; le tableau ci-dessous donne la même liste en texte.', ' Click a folder to open it; the table below gives the same list as text.') : '';
    figure.append(el('figcaption', { class: 'treemap-caption' }, `${map.caption}.${hint}`), surface, legend);
    return figure;
  }

  window.MultitoolTreemap = { build, layout };
})();
