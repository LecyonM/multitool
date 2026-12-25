/* Carte du monde à plat, zoomable, avec une épingle rouge « façon Google Maps ».
   Affichée sous le résultat d'un outil dont le tableau contient une ligne « Coordonnées » (« latitude, longitude »).
   Zoom : boutons + et −, molette, pincement/double-clic, glisser pour se déplacer, flèches et + − 0 au clavier. */
(() => {
  'use strict';

  const NS = 'http://www.w3.org/2000/svg';
  // Latitudes 85° N à 58° S : on coupe l'Antarctique, sans intérêt ici.
  const FULL = { x: 0, y: 5, w: 360, h: 143 };
  const RATIO = FULL.h / FULL.w;
  const MIN_WIDTH = 1.5; // degrés de longitude visibles au maximum de zoom (de l'ordre du quartier)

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
      'aria-label': `${caption}. Flèches pour se déplacer, plus et moins pour zoomer, zéro pour tout voir.`,
      preserveAspectRatio: 'xMidYMid meet',
    });
    root.append(svg('rect', { class: 'geomap-sea', x: -360, y: -90, width: 1080, height: 360 }));
    const grid = svg('path', { class: 'geomap-grid' });
    root.append(grid);
    root.append(svg('path', { class: 'geomap-land', d: data.land }));
    root.append(svg('path', { class: 'geomap-border', d: data.borders }));
    const halo = svg('circle', { class: 'geomap-halo', cx: px, cy: py });
    const shadow = svg('ellipse', { class: 'geomap-shadow' });
    const steps = (route || []).map((step, index) => ({ ...step, x: step.lon + 180, y: 90 - step.lat, n: index + 1 }));
    const path = svg('polyline', { class: 'geomap-route' });
    path.setAttribute('points', steps.map((step) => `${step.x},${step.y}`).join(' '));
    const marks = steps.map((step) => {
      const mark = svg('g', { class: 'geomap-step' });
      const title = svg('title', {});
      title.textContent = step.label || `Saut ${step.n}`;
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

    function draw() {
      root.setAttribute('viewBox', `${view.x} ${view.y} ${view.w} ${view.h}`);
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
      status.textContent = factor < 1.05 ? 'Monde entier' : `Zoom ×${factor < 10 ? factor.toFixed(1).replace('.', ',') : Math.round(factor)}`;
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

    const plus = button('+', 'Zoomer', () => zoomBy(2));
    const minus = button('−', 'Dézoomer', () => zoomBy(0.5));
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
      ? button('Zoom sur le trajet', 'Cadrer la carte sur le trajet', fitRoute)
      : button('Zoom sur l’épingle', 'Zoomer sur l’endroit localisé', () => showWindow(24));
    const world = button('Monde entier', 'Revoir le monde entier', () => {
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
