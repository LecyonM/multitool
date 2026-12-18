// Gestion du thème (clair / sombre / automatique) et du mode contraste élevé.
// Chargé dans <head> : le thème est donc appliqué avant le premier affichage.
(() => {
  'use strict';

  const KEY = 'multitool.prefs';
  const THEMES = ['auto', 'light', 'dark'];
  // Styles (palette, police, décor) : voir css/designs.css. Chacun existe en clair et en sombre.
  const DESIGNS = ["classic", "terminal", "ambre", "nord", "blueprint", "solarise", "gruvbox", "tokyo", "synthwave", "cyber", "redteam", "noc", "carbon", "suisse", "papier", "monokai", "nocturne", "fluent"];
  // Taille de l'interface en % (la fenêtre ne change pas : texte, champs et tableaux grossissent ou rétrécissent à l'intérieur).
  const SCALES = [75, 80, 85, 90, 95, 100, 105, 110, 115, 120, 125];
  const root = document.documentElement;

  const media = (query) => (window.matchMedia ? window.matchMedia(query) : { matches: false });
  const systemDark = media('(prefers-color-scheme: dark)');
  const systemContrast = media('(prefers-contrast: more)');

  function read() {
    try {
      return JSON.parse(localStorage.getItem(KEY)) || {};
    } catch {
      return {};
    }
  }

  function write() {
    try {
      localStorage.setItem(KEY, JSON.stringify(prefs));
    } catch {
      /* stockage indisponible : les préférences ne seront pas conservées */
    }
  }

  const saved = read();
  const prefs = {
    theme: THEMES.includes(saved.theme) ? saved.theme : 'dark',
    design: DESIGNS.includes(saved.design) ? saved.design : 'terminal',
    // null = suivre le réglage du système.
    // Une ancienne valeur hors liste (ex. 150) est ramenée à la taille permise la plus proche.
    scale: typeof saved.scale === 'number' ? SCALES.reduce((best, s) => (Math.abs(s - saved.scale) < Math.abs(best - saved.scale) ? s : best), 100) : 100,
    contrast: typeof saved.contrast === 'boolean' ? saved.contrast : null,
  };

  const api = {
    get theme() {
      return prefs.theme;
    },
    /** Vrai si le contraste élevé est actif (choix de l'utilisateur ou du système). */
    get contrast() {
      return prefs.contrast === null ? Boolean(systemContrast.matches) : prefs.contrast;
    },
    get design() {
      return prefs.design;
    },
    get scale() {
      return prefs.scale;
    },
    get scales() {
      return SCALES.slice();
    },
    setScale(value) {
      const number = Number(value);
      if (!SCALES.includes(number)) return;
      prefs.scale = number;
      write();
      apply();
    },
    /** Plus grand (+1) ou plus petit (-1) ; 0 revient à 100 %. */
    stepScale(direction) {
      if (direction === 0) return api.setScale(100);
      const at = SCALES.indexOf(prefs.scale) + direction;
      if (at >= 0 && at < SCALES.length) api.setScale(SCALES[at]);
    },
    setDesign(value) {
      if (!DESIGNS.includes(value)) return;
      prefs.design = value;
      write();
      apply();
    },
    setTheme(value) {
      if (!THEMES.includes(value)) return;
      prefs.theme = value;
      write();
      apply();
    },
    setContrast(value) {
      prefs.contrast = Boolean(value);
      write();
      apply();
    },
  };

  function apply() {
    const dark = prefs.theme === 'auto' ? Boolean(systemDark.matches) : prefs.theme === 'dark';
    root.dataset.theme = dark ? 'dark' : 'light';
    root.dataset.contrast = api.contrast ? 'more' : 'normal';
    root.dataset.design = prefs.design;
    root.dataset.scale = String(prefs.scale);
    root.style.setProperty('--ui-zoom', String(prefs.scale / 100));
    document.dispatchEvent(new CustomEvent('themechange'));
  }

  for (const query of [systemDark, systemContrast]) {
    if (query.addEventListener) query.addEventListener('change', apply);
  }

  window.MultitoolTheme = api;
  apply();
})();
