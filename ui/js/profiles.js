/* Favoris et profils de réglages. Un profil est un jeu de valeurs du formulaire d'un outil, enregistré sous un nom
   (ex. « Réseau du bureau » pour le scanner de ports). Tout reste dans le stockage local de l'application : rien n'est envoyé.
   Les champs confidentiels (type « secret ») ne sont jamais enregistrés. */
(function () {
  'use strict';

  const I18N = window.MultitoolI18n;

  const FAVORITES_KEY = 'multitool.favorites';
  const PROFILES_PREFIX = 'multitool.profiles.';
  const MAX_PROFILES = 30; // par outil
  const MAX_NAME = 40;

  function read(key, fallback) {
    try {
      const raw = localStorage.getItem(key);
      return raw ? JSON.parse(raw) : fallback;
    } catch {
      return fallback;
    }
  }

  function write(key, value) {
    try {
      localStorage.setItem(key, JSON.stringify(value));
      return true;
    } catch {
      return false; // stockage plein ou indisponible
    }
  }

  /* ---------- Favoris ---------- */

  function favorites() {
    const list = read(FAVORITES_KEY, []);
    return Array.isArray(list) ? list.filter((id) => typeof id === 'string') : [];
  }

  function isFavorite(id) {
    return favorites().includes(id);
  }

  /** Ajoute ou retire un favori ; renvoie le nouvel état (vrai = favori). */
  function toggleFavorite(id) {
    const list = favorites();
    const at = list.indexOf(id);
    if (at >= 0) list.splice(at, 1);
    else list.push(id);
    write(FAVORITES_KEY, list);
    return at < 0;
  }

  /* ---------- Profils ---------- */

  /** Profils d'un outil, triés par nom : [{ name, values }]. */
  function list(id) {
    const stored = read(PROFILES_PREFIX + id, []);
    if (!Array.isArray(stored)) return [];
    return stored
      .filter((p) => p && typeof p.name === 'string' && p.values && typeof p.values === 'object')
      .sort((a, b) => a.name.localeCompare(b.name, I18N.lang, { sensitivity: 'base' }));
  }

  /** Nettoie un nom saisi : espaces superflus retirés, longueur limitée. */
  function cleanName(name) {
    return String(name || '').replace(/\s+/g, ' ').trim().slice(0, MAX_NAME);
  }

  /** Valeurs à garder : uniquement les champs de l'outil, sans champ confidentiel. */
  function pick(fields, values) {
    const kept = {};
    for (const field of fields) {
      if (field.kind.type === 'secret' || !(field.id in values)) continue;
      kept[field.id] = values[field.id];
    }
    return kept;
  }

  /** Enregistre (ou remplace, sans tenir compte de la casse) un profil. Renvoie le nom retenu, ou null si impossible. */
  function save(id, name, fields, values) {
    const clean = cleanName(name);
    if (!clean) return null;
    const profiles = list(id).filter((p) => p.name.toLowerCase() !== clean.toLowerCase());
    if (profiles.length >= MAX_PROFILES) return null;
    profiles.push({ name: clean, values: pick(fields, values) });
    return write(PROFILES_PREFIX + id, profiles) ? clean : null;
  }

  function remove(id, name) {
    const profiles = list(id).filter((p) => p.name !== name);
    write(PROFILES_PREFIX + id, profiles);
  }

  function exists(id, name) {
    const clean = cleanName(name).toLowerCase();
    return list(id).some((p) => p.name.toLowerCase() === clean);
  }

  window.MultitoolProfiles = { favorites, isFavorite, toggleFavorite, list, save, remove, exists, cleanName, MAX_NAME, MAX_PROFILES };
})();
