// Langue de l'interface (français ou anglais).
// Chargé dans <head> juste après theme.js : la langue est connue avant tout le reste.
//
// Le français est la langue d'origine. Chaque texte de l'interface est écrit avec son équivalent anglais :
//   - dans le JavaScript : `t('Exécuter', 'Run')` ;
//   - dans index.html : attributs `data-en` (texte), `data-en-title`, `data-en-aria-label`, `data-en-placeholder`.
// Les textes des outils (noms, champs, résultats) viennent du moteur Rust, qui les produit déjà dans la langue choisie
// (voir la commande `set_language`).
(() => {
  'use strict';

  const KEY = 'multitool.lang';
  const LANGS = ['fr', 'en'];

  function read() {
    try {
      const saved = localStorage.getItem(KEY);
      return LANGS.includes(saved) ? saved : 'fr';
    } catch {
      return 'fr';
    }
  }

  const lang = read();
  document.documentElement.lang = lang;

  /** Le texte français ou anglais, selon la langue choisie. Les deux sont évalués : rien de coûteux dedans. */
  const t = (fr, en) => (lang === 'en' ? en : fr);

  /** « 1 fichier » / « 3 fichiers » (ou « 1 file » / « 3 files »). */
  const plural = (n, one, many) => `${n} ${n > 1 ? many : one}`;

  /** Remplace les textes français de la page statique par leur version anglaise (attributs `data-en*`). */
  function apply(root) {
    if (lang !== 'en') return;
    const scope = root || document;
    for (const el of scope.querySelectorAll('[data-en]')) el.textContent = el.dataset.en;
    for (const attr of ['title', 'aria-label', 'placeholder', 'alt']) {
      const data = `data-en-${attr}`;
      for (const el of scope.querySelectorAll(`[${data}]`)) el.setAttribute(attr, el.getAttribute(data));
    }
  }

  const api = {
    /** Langue courante : `fr` ou `en`. */
    get lang() {
      return lang;
    },
    get isEn() {
      return lang === 'en';
    },
    /** Pour `toLocaleString`, `Intl`, etc. */
    get locale() {
      return lang === 'en' ? 'en-US' : 'fr-FR';
    },
    langs: LANGS.slice(),
    t,
    plural,
    apply,
    /**
     * Change de langue. L'interface se reconstruit entièrement (rechargement de la fenêtre) : les résultats affichés
     * disparaissent, les réglages, favoris et profils restent.
     */
    async set(next) {
      if (!LANGS.includes(next) || next === lang) return;
      try {
        localStorage.setItem(KEY, next);
      } catch {
        /* stockage indisponible : la langue ne sera pas conservée */
      }
      const invoke = window.__TAURI__ && window.__TAURI__.core ? window.__TAURI__.core.invoke : null;
      if (invoke) {
        try {
          await invoke('set_language', { code: next });
        } catch {
          /* le moteur reprendra la langue au prochain démarrage de l'interface */
        }
      }
      window.location.reload();
    },
  };

  window.MultitoolI18n = api;
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', () => apply());
  else apply();
})();
