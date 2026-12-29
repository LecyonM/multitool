/* Captures des aides : pas des photos, mais la vraie page de l'outil, figée après l'exemple et redessinée ici.
   Elles prennent donc le style, le thème et le contraste choisis, sans une image par combinaison.

   Une capture (`help/shot/<id>.json`) est un arbre : un texte, ou [balise, attributs ou 0, ...enfants]. Elle est dessinée dans
   un cadre isolé (`sandbox` : aucun script) aux dimensions de la fenêtre d'origine, puis réduite à la largeur disponible.
   Seules les balises et les attributs ci-dessous passent ; rien n'est interprété comme du HTML. Fabrication : scripts/help-shot.js. */
(() => {
  'use strict';

  const SVG = 'http://www.w3.org/2000/svg';
  const TAGS = new Set(
    ('a b br button caption code dd details div dl dt em fieldset figcaption figure form h1 h2 h3 h4 header hr i img input label legend li mark ol option output p pre progress ' +
      'section select small span strong sub summary sup table tbody td textarea tfoot th thead tr u ul ' +
      'svg circle clipPath defs ellipse g line linearGradient path polygon polyline rect stop text title tspan use').split(' '),
  );
  const NAMES = new Set(
    ('class style type value checked selected disabled open multiple rows cols size min max placeholder colspan rowspan scope start src width height ' +
      'aria-current aria-expanded aria-pressed aria-selected id viewBox preserveAspectRatio d x y x1 y1 x2 y2 cx cy r rx ry dx dy points offset ' +
      'fill fill-opacity fill-rule clip-path clip-rule stroke stroke-width stroke-dasharray stroke-linecap stroke-linejoin stroke-opacity shape-rendering opacity ' +
      'transform text-anchor dominant-baseline font-size font-weight vector-effect paint-order gradientUnits gradientTransform stop-color stop-opacity').split(' '),
  );

  /** Attribut admis : nom connu ou donnée de mise en forme (`data-…`), et jamais d'adresse extérieure. */
  function allowed(name, value) {
    if (!NAMES.has(name) && !/^data-[a-z-]+$/.test(name)) return false;
    if (name === 'src') return /^data:image\/(png|jpeg|webp);base64,/.test(value);
    return !/url\((?!\s*["']?#)/i.test(value);
  }

  /** Première anomalie d'un arbre, ou `null` s'il est correct. Sert aux essais (`tests/shot.test.mjs`). */
  function problem(node, depth = 0) {
    if (typeof node === 'string') return null;
    if (!Array.isArray(node) || typeof node[0] !== 'string') return `nœud illisible : ${JSON.stringify(node).slice(0, 60)}`;
    if (depth > 60) return 'trop profond';
    const [tag, attributes, ...children] = node;
    if (!TAGS.has(tag)) return `balise ${tag}`;
    for (const [name, value] of Object.entries(attributes || {})) if (!allowed(name, String(value))) return `attribut ${name} de ${tag}`;
    for (const child of children) {
      const found = problem(child, depth + 1);
      if (found) return found;
    }
    return null;
  }

  function draw(page, node, inSvg = false) {
    if (typeof node === 'string') return page.createTextNode(node);
    const [tag, attributes, ...children] = node;
    if (!TAGS.has(tag)) return page.createTextNode('');
    const svg = inSvg || tag === 'svg';
    const element = svg ? page.createElementNS(SVG, tag) : page.createElement(tag);
    for (const [name, value] of Object.entries(attributes || {})) if (allowed(name, String(value))) element.setAttribute(name, value);
    for (const child of children) element.append(draw(page, child, svg));
    return element;
  }

  const shown = new Set();

  /** Recopie l'apparence de l'application (style, thème, contraste) dans le cadre. */
  function dress(page) {
    for (const name of ['theme', 'contrast', 'design']) page.documentElement.dataset[name] = document.documentElement.dataset[name] || '';
  }

  /** L'image de la capture ; elle se dessine dès qu'elle est affichée, et suit la largeur disponible. */
  function build(shot, label) {
    const box = document.createElement('div');
    box.className = 'help-shot';
    box.setAttribute('role', 'img');
    box.setAttribute('aria-label', label);
    const frame = document.createElement('iframe');
    frame.setAttribute('sandbox', 'allow-same-origin');
    frame.setAttribute('aria-hidden', 'true');
    frame.tabIndex = -1;
    frame.title = '';
    frame.style.width = `${shot.window}px`;
    frame.srcdoc = '<!doctype html><html lang="fr" class="is-shot"><head></head><body data-view="tool"></body></html>';
    box.append(frame);

    let main = null;
    const fit = () => {
      if (!main || !box.clientWidth) return;
      const height = Math.min(Math.ceil(main.getBoundingClientRect().height), shot.height);
      const ratio = box.clientWidth / shot.width;
      frame.style.height = `${height}px`;
      frame.style.transform = `scale(${ratio}) translateX(${-shot.left}px)`;
      box.style.height = `${Math.round(height * ratio)}px`;
    };
    frame.addEventListener('load', () => {
      const page = frame.contentDocument;
      if (!page || main) return;
      dress(page);
      main = page.createElement('div');
      main.className = 'main';
      main.style.left = `${shot.left}px`;
      main.style.width = `${shot.width}px`;
      main.append(draw(page, shot.page));
      const sheets = [...document.querySelectorAll('link[rel="stylesheet"]')].map((link) => {
        const copy = page.createElement('link');
        copy.rel = 'stylesheet';
        copy.href = link.href;
        page.head.append(copy);
        return copy;
      });
      page.body.append(main);
      // Montrée une fois habillée, sinon la page sans style clignoterait. On regarde d'ici : dans un cadre sans script, le
      // moteur de Linux et de macOS n'envoie pas l'événement « load » des feuilles de style. Au pire, montrée après 4 s.
      const start = performance.now();
      const wait = () => {
        const dressed = sheets.every((sheet) => sheet.sheet) && page.fonts.status === 'loaded';
        if (!dressed && performance.now() - start < 4000) return requestAnimationFrame(wait);
        fit();
        // Une police qui arrive juste après peut changer la hauteur.
        setTimeout(fit, 300);
        return box.classList.add('is-ready');
      };
      requestAnimationFrame(wait);
    });
    let width = 0;
    new ResizeObserver(() => {
      if (box.clientWidth === width) return;
      width = box.clientWidth;
      requestAnimationFrame(fit);
    }).observe(box);
    shown.add({ box, frame, fit });
    return box;
  }

  if (typeof document !== 'undefined' && document.addEventListener) {
    // Le thème peut changer pendant que l'aide est ouverte (thème automatique) ; les captures refermées sont oubliées.
    document.addEventListener('themechange', () => {
      for (const one of shown) {
        if (!one.box.isConnected) shown.delete(one);
        else if (one.frame.contentDocument) {
          dress(one.frame.contentDocument);
          one.fit();
        }
      }
    });
  }

  window.MultitoolShot = { build, problem, allowed };
})();
