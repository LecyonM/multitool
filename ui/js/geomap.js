/* Carte du monde à plat, zoomable, avec une épingle rouge « façon Google Maps ».
   Affichée sous le résultat d'un outil dont le tableau contient une ligne « Coordonnées » (« latitude, longitude »).
   Zoom : boutons + et −, molette, pincement/double-clic, glisser pour se déplacer, flèches et + − 0 au clavier.

   Trois niveaux de détail, tous embarqués (la carte marche hors ligne) :
   - le fond mondial 1:50 m (`geomap-data.js`), toujours chargé ;
   - les villes et les noms de pays (`geomap-places.js`), affichés selon leur importance et le zoom, sans se chevaucher ;
   - le relief 1:10 m (`geomap-detail.js`, plusieurs Mo) : côtes, lacs, frontières et régions en tuiles de 10°. Il n'est chargé qu'au premier
     zoom un peu poussé, et remplace alors le fond mondial. Si son chargement échoue, le fond mondial reste. */
(() => {
  'use strict';

  const I18N = window.MultitoolI18n;
  const { t } = I18N;

  const NS = 'http://www.w3.org/2000/svg';
  // Latitudes 85° N à 58° S : on coupe l'Antarctique, sans intérêt ici.
  const FULL = { x: 0, y: 5, w: 360, h: 143 };
  const RATIO = FULL.h / FULL.w;
  const MIN_WIDTH = 0.6; // degrés de longitude visibles au maximum de zoom (de l'ordre de la ville)
  const PRELOAD_WIDTH = 140; // le relief détaillé se charge dès qu'on s'approche un peu…
  const DETAIL_WIDTH = 60; // …et remplace le fond mondial quand la vue fait moins de 60° de large
  const REGION_WIDTH = 32; // limites des régions (états, provinces) : en dessous de 32°
  const CITY_BIAS = 0.8; // villes : plus la valeur est grande, plus il y en a à un zoom donné
  const COUNTRY_BIAS = 0.5;
  const MAX_PLACES = 170; // villes affichées au plus (points et noms)
  const LABEL_PX = 11; // taille des noms, en pixels d'écran

  function svg(tag, attrs) {
    const node = document.createElementNS(NS, tag);
    for (const [key, value] of Object.entries(attrs || {})) node.setAttribute(key, value);
    return node;
  }

  /** « 48.8566, 2.3522 » -> { lat, lon } (ou null). */
  function parseCoordinates(text) {
    const match = /^\s*(-?\d+(?:\.\d+)?)\s*,\s*(-?\d+(?:\.\d+)?)\s*$/.exec(text || '');
    if (!match) return null;
    const lat = parseFloat(match[1]);
    const lon = parseFloat(match[2]);
    return Math.abs(lat) <= 90 && Math.abs(lon) <= 180 ? { lat, lon } : null;
  }

  /** Vue (centre + largeur) ramenée dans les limites de la carte. */
  function clampView(view) {
    const w = Math.min(FULL.w, Math.max(MIN_WIDTH, view.w));
    const h = w * RATIO;
    const x = Math.min(FULL.x + FULL.w - w, Math.max(FULL.x, view.x));
    const y = Math.min(FULL.y + FULL.h - h, Math.max(FULL.y, view.y));
    return { x, y, w, h };
  }

  // ── Relief détaillé, chargé une seule fois pour toutes les cartes ──
  let detailState = 'idle'; // idle | loading | ready | failed
  const waiting = new Set();

  /** Charge `geomap-detail.js` s'il ne l'est pas déjà ; `then` est appelé quand il est prêt (jamais s'il échoue). */
  function loadDetail(then) {
    if (window.MultitoolGeoDetail) return;
    waiting.add(then);
    if (detailState !== 'idle') return;
    detailState = 'loading';
    const script = document.createElement('script');
    script.src = 'js/geomap-detail.js';
    script.onload = () => {
      detailState = window.MultitoolGeoDetail ? 'ready' : 'failed';
      for (const callback of waiting) callback();
      waiting.clear();
    };
    script.onerror = () => {
      detailState = 'failed';
      waiting.clear();
    };
    document.head.append(script);
  }

  // ── Largeur des noms (pour qu'ils ne se chevauchent pas) ──
  const widths = new Map();
  let canvas = null;

  /** Largeur en pixels de `text` dans la police `family` à `px` pixels (estimée si le canevas est indisponible). */
  function textWidth(text, family, px) {
    const key = `${px}|${family}|${text}`;
    let width = widths.get(key);
    if (width !== undefined) return width;
    if (canvas === null) canvas = document.createElement('canvas').getContext('2d') || false;
    if (canvas) {
      canvas.font = `${px}px ${family}`;
      width = canvas.measureText(text).width;
    } else {
      width = text.length * px * 0.6;
    }
    if (widths.size > 20000) widths.clear();
    widths.set(key, width);
    return width;
  }

  function button(label, title, onClick) {
    const node = document.createElement('button');
    node.type = 'button';
    node.className = 'geomap-button';
    node.textContent = label;
    node.title = title;
    node.setAttribute('aria-label', title);
    node.addEventListener('click', onClick);
    return node;
  }

  /** Carte complète : barre de zoom + dessin. Renvoie l'élément à insérer.
      `route` (facultatif) : étapes [{ lat, lon, label }] d'un trajet, tracées en ligne avec des points numérotés. */
  function build(position, caption, route) {
    const data = window.MultitoolGeoData || { land: '', borders: '' };
    const px = position.lon + 180;
    const py = 90 - position.lat;
    let view = { ...FULL };

    const root = svg('svg', {
      class: 'geomap-svg',
      role: 'img',
      tabindex: '0',
      'aria-label': t(`${caption}. Flèches pour se déplacer, plus et moins pour zoomer, zéro pour tout voir.`, `${caption}. Arrow keys to move, plus and minus to zoom, zero to see everything.`),
      preserveAspectRatio: 'xMidYMid meet',
    });
    root.append(svg('rect', { class: 'geomap-sea', x: -360, y: -90, width: 1080, height: 360 }));
    const grid = svg('path', { class: 'geomap-grid' });
    root.append(grid);
    const baseMap = svg('g', { class: 'geomap-world' }); // fond mondial 1:50 m
    baseMap.append(svg('path', { class: 'geomap-land', d: data.land }), svg('path', { class: 'geomap-border', d: data.borders }));
    root.append(baseMap);
    // Relief détaillé : un groupe par sorte de tracé (terre, régions, frontières, côtes), un chemin par tuile visible.
    const detailLayers = { l: svg('g'), r: svg('g'), b: svg('g'), c: svg('g') };
    const detailGroup = svg('g', { class: 'geomap-detail', display: 'none' });
    detailGroup.append(detailLayers.l, detailLayers.r, detailLayers.b, detailLayers.c);
    root.append(detailGroup);
    const tileNodes = new Map(); // « colonne_ligne » -> { l, r, b, c } (chemins déjà créés)
    const places = svg('g', { class: 'geomap-places', 'aria-hidden': 'true' });
    root.append(places);
    const halo = svg('circle', { class: 'geomap-halo', cx: px, cy: py });
    const shadow = svg('ellipse', { class: 'geomap-shadow' });
    const steps = (route || []).map((step, index) => ({ ...step, x: step.lon + 180, y: 90 - step.lat, n: index + 1 }));
    const path = svg('polyline', { class: 'geomap-route' });
    path.setAttribute('points', steps.map((step) => `${step.x},${step.y}`).join(' '));
    const marks = steps.map((step) => {
      const mark = svg('g', { class: 'geomap-step' });
      const title = svg('title', {});
      title.textContent = step.label || t(`Saut ${step.n}`, `Hop ${step.n}`);
      const text = svg('text', { class: 'geomap-step-text', 'text-anchor': 'middle', y: 1.1 });
      text.textContent = step.n;
      mark.append(title, svg('circle', { class: 'geomap-step-dot', r: 3.2 }), text);
      return mark;
    });
    const pin = svg('g', { class: 'geomap-pin' });
    pin.append(svg('path', { class: 'geomap-pin-body', d: 'M0 0C-3 -5.5 -8.5 -10 -8.5 -16.5A8.5 8.5 0 0 1 8.5 -16.5C8.5 -10 3 -5.5 0 0Z' }));
    pin.append(svg('circle', { class: 'geomap-pin-dot', cx: 0, cy: -16.5, r: 3.4 }));
    if (steps.length) root.append(path, ...marks);
    else root.append(halo, shadow, pin);

    const status = document.createElement('span');
    status.className = 'geomap-zoom';
    status.setAttribute('aria-live', 'polite');

    const TILE_CLASS = { l: 'geomap-dland', r: 'geomap-dregion', b: 'geomap-dborder', c: 'geomap-dcoast' };

    /** Montre les tuiles du relief qui croisent la vue (les autres sont masquées, leurs chemins gardés pour y revenir vite). */
    function updateTiles(detail) {
      detailGroup.setAttribute('transform', `scale(${detail.unit})`);
      const size = detail.tile;
      const wanted = new Set();
      for (let cx = Math.floor(view.x / size); cx <= Math.floor((view.x + view.w) / size); cx++) {
        for (let cy = Math.floor(view.y / size); cy <= Math.floor((view.y + view.h) / size); cy++) {
          const key = `${cx}_${cy}`;
          const tile = detail.tiles[key];
          if (!tile) continue;
          wanted.add(key);
          if (tileNodes.has(key)) continue;
          const nodes = {};
          for (const kind of Object.keys(tile)) {
            nodes[kind] = svg('path', { class: TILE_CLASS[kind], d: tile[kind] });
            detailLayers[kind].append(nodes[kind]);
          }
          tileNodes.set(key, nodes);
        }
      }
      for (const [key, nodes] of tileNodes) {
        for (const [kind, node] of Object.entries(nodes)) {
          const on = wanted.has(key) && (kind !== 'r' || view.w <= REGION_WIDTH);
          if (node.dataset.on !== String(on)) {
            node.dataset.on = String(on);
            node.setAttribute('display', on ? 'inline' : 'none');
          }
        }
      }
    }

    /** Noms de pays puis villes, du plus important au moins important, en sautant ceux qui en recouvriraient un autre. */
    function refreshPlaces() {
      const data = window.MultitoolGeoPlaces;
      const box = root.getBoundingClientRect();
      if (!data || box.width < 80) {
        places.replaceChildren();
        return;
      }
      const scale = box.width / view.w; // pixels par degré
      const unit = 1 / scale; // unités de carte par pixel
      const zoom = Math.log2((scale * 360) / 256); // niveau de zoom équivalent d'une carte web de tuiles 256 px
      const family = getComputedStyle(root).fontFamily;
      const fragment = document.createDocumentFragment();
      const hit = (taken, r) => taken.some((t) => r.l < t.r && r.r > t.l && r.t < t.b && r.b > t.t);
      const toScreen = (x, y) => [(x - view.x) * scale, (y - view.y) * scale];
      const inside = (sx, sy, margin) => sx > -margin && sx < box.width + margin && sy > -margin && sy < box.height + margin;

      // Zones couvertes par l'épingle (ou les points numérotés du trajet) : aucun nom n'y est écrit.
      const s = box.width / FULL.w; // pixels par unité d'écran des repères
      const blockers = [];
      if (steps.length) {
        for (const step of steps) {
          const [bx, by] = toScreen(step.x, step.y);
          const r = 3.2 * 0.9 * s + 2;
          blockers.push({ l: bx - r, r: bx + r, t: by - r, b: by + r });
        }
      } else {
        const [bx, by] = toScreen(px, py);
        const half = 9.5 * 1.05 * s;
        blockers.push({ l: bx - half, r: bx + half, t: by - 25 * 1.05 * s, b: by + 2 });
      }

      const countryBoxes = [];
      for (const [frName, x, y, minZoom, maxZoom, enName] of data.countries) {
        const name = I18N.isEn && enName ? enName : frName;
        if (zoom + COUNTRY_BIAS < minZoom || zoom + COUNTRY_BIAS > maxZoom + 4) continue;
        const [sx, sy] = toScreen(x, y);
        if (!inside(sx, sy, 0)) continue;
        const half = textWidth(name, family, LABEL_PX) / 2 + 4;
        const rect = { l: sx - half, r: sx + half, t: sy - 8, b: sy + 8 };
        if (hit(countryBoxes, rect) || hit(blockers, rect)) continue;
        countryBoxes.push(rect);
        const text = svg('text', { class: 'geomap-country', x, y: y + 0.3 * LABEL_PX * unit, 'text-anchor': 'middle' });
        text.textContent = name;
        fragment.append(text);
      }

      const taken = [];
      let shown = 0;
      for (const [frName, x, y, minZoom, capital, enName] of data.cities) {
        const name = I18N.isEn && enName ? enName : frName;
        if (zoom + CITY_BIAS < minZoom) continue;
        const [sx, sy] = toScreen(x, y);
        if (!inside(sx, sy, 6)) continue;
        const width = textWidth(name, family, LABEL_PX);
        const dot = { l: sx - 4, r: sx + 4, t: sy - 4, b: sy + 4 };
        if (hit(taken, dot)) continue;
        // Le nom va à droite du point ; à défaut, à gauche ; à défaut, le point reste seul.
        const right = { l: sx + 5, r: sx + 8 + width, t: sy - 8, b: sy + 8 };
        const leftSide = { l: sx - 8 - width, r: sx - 5, t: sy - 8, b: sy + 8 };
        const free = (r) => !hit(taken, r) && !hit(blockers, r);
        const side = free(right) ? 'right' : free(leftSide) ? 'left' : '';
        if (!side && zoom < 5) continue; // en vue large, pas de points sans nom
        taken.push(dot);
        fragment.append(svg('circle', { class: capital ? 'geomap-city is-capital' : 'geomap-city', cx: x, cy: y, r: (capital ? 2.9 : 2.3) * unit }));
        if (side) {
          taken.push(side === 'right' ? right : leftSide);
          const text = svg('text', {
            class: capital ? 'geomap-city-name is-capital' : 'geomap-city-name',
            x: x + (side === 'right' ? 6 : -6) * unit,
            y: y + 0.35 * LABEL_PX * unit,
            'text-anchor': side === 'right' ? 'start' : 'end',
          });
          text.textContent = name;
          fragment.append(text);
        }
        if (++shown >= MAX_PLACES) break;
      }
      places.setAttribute('font-size', (LABEL_PX * unit).toFixed(5));
      places.setAttribute('stroke-width', (3 * unit).toFixed(5));
      places.replaceChildren(fragment);
    }

    /** Remet à jour tout ce qui dépend de la vue et coûte cher : relief, villes. Regroupé sur l'image suivante pendant un glissement. */
    function refreshLayers() {
      const detail = window.MultitoolGeoData && window.MultitoolGeoDetail;
      const useDetail = Boolean(detail) && view.w <= DETAIL_WIDTH;
      baseMap.setAttribute('display', useDetail ? 'none' : 'inline');
      detailGroup.setAttribute('display', useDetail ? 'inline' : 'none');
      if (useDetail) updateTiles(detail);
      refreshPlaces();
    }

    let pendingFrame = 0;
    function scheduleLayers() {
      if (pendingFrame) return;
      pendingFrame = requestAnimationFrame(() => {
        pendingFrame = 0;
        refreshLayers();
      });
    }
    if (typeof ResizeObserver === 'function') new ResizeObserver(scheduleLayers).observe(root);

    function draw() {
      root.setAttribute('viewBox', `${view.x} ${view.y} ${view.w} ${view.h}`);
      if (view.w <= PRELOAD_WIDTH) loadDetail(scheduleLayers);
      scheduleLayers();
      const k = view.w / FULL.w; // unités de carte par « unité d'écran » : l'épingle garde sa taille à l'écran
      marks.forEach((mark, i) => mark.setAttribute('transform', `translate(${steps[i].x} ${steps[i].y}) scale(${(0.9 * k).toFixed(5)})`));
      pin.setAttribute('transform', `translate(${px} ${py}) scale(${(1.05 * k).toFixed(5)})`);
      halo.setAttribute('r', (6 * k).toFixed(4));
      shadow.setAttribute('cx', px);
      shadow.setAttribute('cy', py);
      shadow.setAttribute('rx', (2.2 * k).toFixed(4));
      shadow.setAttribute('ry', (0.8 * k).toFixed(4));
      // Quadrillage : tous les 30° en vue large, plus fin quand on s'approche.
      const step = view.w > 120 ? 30 : view.w > 40 ? 10 : view.w > 12 ? 5 : 1;
      let lines = '';
      for (let x = Math.ceil(view.x / step) * step; x <= view.x + view.w; x += step) lines += `M${x} ${view.y}V${view.y + view.h}`;
      for (let y = Math.ceil(view.y / step) * step; y <= view.y + view.h; y += step) lines += `M${view.x} ${y}H${view.x + view.w}`;
      grid.setAttribute('d', lines);
      const factor = FULL.w / view.w;
      status.textContent = factor < 1.05 ? t('Monde entier', 'Whole world') : t(`Zoom ×${factor < 10 ? factor.toFixed(1).replace('.', I18N.isEn ? '.' : ',') : Math.round(factor)}`, `Zoom ×${factor < 10 ? factor.toFixed(1) : Math.round(factor)}`);
      minus.disabled = view.w >= FULL.w - 0.01;
      plus.disabled = view.w <= MIN_WIDTH + 0.01;
    }

    /** Zoom d'un facteur `factor`, le point (fx, fy) (fractions 0..1 de la fenêtre) restant fixe. */
    function zoomBy(factor, fx = 0.5, fy = 0.5) {
      const w = Math.min(FULL.w, Math.max(MIN_WIDTH, view.w / factor));
      const h = w * RATIO;
      view = clampView({ x: view.x + fx * view.w - fx * w, y: view.y + fy * view.h - fy * h, w });
      draw();
    }

    function showWindow(width) {
      const w = Math.min(FULL.w, Math.max(MIN_WIDTH, width));
      view = clampView({ x: px - w / 2, y: py - (w * RATIO) / 2, w });
      draw();
    }

    const plus = button('+', t('Zoomer', 'Zoom in'), () => zoomBy(2));
    const minus = button('−', t('Dézoomer', 'Zoom out'), () => zoomBy(0.5));
    function fitRoute() {
      const xs = steps.map((step) => step.x);
      const ys = steps.map((step) => step.y);
      const spanX = Math.max(...xs) - Math.min(...xs);
      const spanY = Math.max(...ys) - Math.min(...ys);
      const w = Math.max(MIN_WIDTH, spanX * 1.3 + 6, (spanY * 1.3 + 6) / RATIO);
      const cx = (Math.max(...xs) + Math.min(...xs)) / 2;
      const cy = (Math.max(...ys) + Math.min(...ys)) / 2;
      view = clampView({ x: cx - w / 2, y: cy - (w * RATIO) / 2, w });
      draw();
    }
    const toPin = steps.length
      ? button(t('Zoom sur le trajet', 'Zoom to the route'), t('Cadrer la carte sur le trajet', 'Fit the map to the route'), fitRoute)
      : button(t('Zoom sur l’épingle', 'Zoom on the pin'), t('Zoomer sur l’endroit localisé', 'Zoom in on the located place'), () => showWindow(10));
    const world = button(t('Monde entier', 'Whole world'), t('Revoir le monde entier', 'See the whole world again'), () => {
      view = { ...FULL };
      draw();
    });

    function fractions(event) {
      const box = root.getBoundingClientRect();
      // preserveAspectRatio « meet » : la carte peut laisser des marges, on mesure donc sur la zone réellement dessinée.
      const scale = Math.min(box.width / view.w, box.height / view.h);
      const drawnW = view.w * scale;
      const drawnH = view.h * scale;
      const left = box.left + (box.width - drawnW) / 2;
      const top = box.top + (box.height - drawnH) / 2;
      return { fx: Math.min(1, Math.max(0, (event.clientX - left) / drawnW)), fy: Math.min(1, Math.max(0, (event.clientY - top) / drawnH)), scale };
    }

    root.addEventListener(
      'wheel',
      (event) => {
        event.preventDefault();
        const { fx, fy } = fractions(event);
        zoomBy(event.deltaY < 0 ? 1.4 : 1 / 1.4, fx, fy);
      },
      { passive: false },
    );
    root.addEventListener('dblclick', (event) => {
      const { fx, fy } = fractions(event);
      zoomBy(2, fx, fy);
    });

    // Glisser pour se déplacer.
    let drag = null;
    root.addEventListener('pointerdown', (event) => {
      if (event.button !== 0) return;
      drag = { x: event.clientX, y: event.clientY, view: { ...view }, scale: fractions(event).scale };
      root.setPointerCapture(event.pointerId);
      root.classList.add('is-dragging');
    });
    root.addEventListener('pointermove', (event) => {
      if (!drag) return;
      view = clampView({ ...drag.view, x: drag.view.x - (event.clientX - drag.x) / drag.scale, y: drag.view.y - (event.clientY - drag.y) / drag.scale });
      draw();
    });
    const stop = () => {
      drag = null;
      root.classList.remove('is-dragging');
    };
    root.addEventListener('pointerup', stop);
    root.addEventListener('pointercancel', stop);

    root.addEventListener('keydown', (event) => {
      const move = (dx, dy) => {
        view = clampView({ ...view, x: view.x + dx * view.w * 0.2, y: view.y + dy * view.h * 0.2 });
        draw();
      };
      const actions = {
        ArrowLeft: () => move(-1, 0),
        ArrowRight: () => move(1, 0),
        ArrowUp: () => move(0, -1),
        ArrowDown: () => move(0, 1),
        '+': () => zoomBy(2),
        '=': () => zoomBy(2),
        '-': () => zoomBy(0.5),
        '0': () => world.click(),
      };
      const action = actions[event.key];
      if (!action) return;
      event.preventDefault();
      action();
    });

    const bar = document.createElement('div');
    bar.className = 'geomap-bar';
    bar.append(plus, minus, toPin, world, status);
    const wrapper = document.createElement('div');
    wrapper.className = 'geomap-body';
    wrapper.append(bar, root);
    draw(); // la carte s'ouvre toujours sur la Terre entière ; « Zoom sur le trajet » cadre les étapes à la demande
    return wrapper;
  }

  window.MultitoolGeoMap = { parseCoordinates, build, clampView };
})();
