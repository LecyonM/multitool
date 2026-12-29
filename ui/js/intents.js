/* Recherche par intention : « mon wifi », « disque plein », « mot de passe »… mènent au bon outil.
   Un seul vocabulaire pour la barre de recherche (app.js) et la palette (palette.js). Rien n'est envoyé ni enregistré ici. */
(() => {
  'use strict';

  // Mots que les noms et descriptions ne contiennent pas toujours, en français puis en anglais.
  const WORDS = {
    connection_info: 'ma connexion internet adresse ip wifi / my connection internet ip address',
    wifi_analyzer: 'wifi réseau sans fil signal canal box / wireless signal channel',
    network_scanner: 'appareils sur le réseau qui est connecté / devices on my network who is connected',
    port_scanner: 'ports ouverts d un appareil / open ports of a device',
    disk_usage: 'espace disque plein place occupée / full disk space used',
    temp_cleaner: 'nettoyer fichiers temporaires libérer place disque plein / clean temporary files free up space',
    ping_monitor: 'serveur répond régulièrement latence / server answers latency',
    dns_lookup: 'adresse d un site résolution dns / address of a site dns resolution',
    file_hash: 'empreinte checksum sha256 md5 d un fichier / fingerprint of a file',
    bulk_rename: 'renommer plusieurs fichiers d un coup / rename several files at once',
    duplicates: 'fichiers en double doublons / duplicate files',
    qr_generator: 'créer un code qr / create a qr code',
    text_diff: 'comparer deux textes différences / compare two texts differences',
    format_converter: 'convertir json yaml csv xml / convert',
    pwned_password: 'mot de passe compromis fuite sécurité / leaked password security',
    security_audit: 'audit de sécurité de la machine / machine security check',
    startup_manager: 'programmes qui se lancent au démarrage / programs starting with the computer',
    process_monitor: 'processus qui tournent consomment cpu ordinateur lent / running processes slow computer',
    scheduled_tasks: 'tâches planifiées automatiques / automatic scheduled tasks',
  };

  // Mots de liaison : dans une phrase tapée naturellement, ils ne doivent pas écarter un outil.
  const LINKING = new Set(
    ('a ai au aux c ce ces cet cette comment d dans de des du elle en est et eux il ils j je l la le les leur ma mes moi mon n ne nos notre on ou par pas pour qu quel quelle quels quelles qui quoi s sa se ses son sont suis sur ta tes ton tu un une veux voir vos votre vous y ' +
      'an and are at can do does for from how i in is it its me my of on or see show that the this to want what where which who with you your').split(' '),
  );

  /** Minuscules sans accents : « systeme » trouve « Système ». */
  const fold = (text) => String(text || '').normalize('NFD').replace(/\p{Diacritic}/gu, '').toLowerCase();
  /** « Wi-Fi » et « wifi » se valent. */
  const compact = (text) => text.replace(/[-‐‑]/g, '');

  /** Mots d'une saisie ; les mots de liaison partent, sauf s'il n'y a qu'eux (on est peut-être au milieu d'un mot). */
  function split(query) {
    const all = fold(query).split(/[\s,;:!?'’"«»()]+/).map((w) => compact(w).replace(/^\.+|\.+$/g, '')).filter(Boolean);
    const useful = all.filter((w) => !LINKING.has(w));
    return useful.length ? useful : all;
  }

  /** Vrai si le texte (déjà réuni par `searchable`) contient tous les mots. */
  const hasAll = (text, words) => words.every((w) => text.includes(w));
  const searchable = (...parts) => compact(fold(parts.join(' ')));

  /** Outils correspondant à la saisie, le plus probable d'abord. `counts` : nombre d'utilisations par outil. */
  function match(utilities, raw, { counts = {}, category = (name) => name } = {}) {
    const query = compact(fold(raw.trim()));
    if (!query) return [];
    const words = split(raw);
    const scored = [];
    for (const utility of utilities) {
      const name = searchable(utility.name);
      const description = searchable(utility.description);
      const intent = searchable(WORDS[utility.id]);
      const whole = hasAll(name, [query]);
      if (!whole && !hasAll(`${name} ${description} ${intent} ${searchable(category(utility.category))}`, words)) continue;
      let score = 0;
      if (name === query) score += 100;
      else if (name.startsWith(query)) score += 60;
      else if (whole) score += 35;
      for (const w of words) {
        if (intent.includes(w)) score += 14;
        if (name.includes(w)) score += 10;
        if (description.includes(w)) score += 5;
      }
      score += Math.min(8, (counts[utility.id] || 0) * 2);
      scored.push({ utility, score });
    }
    return scored.sort((a, b) => b.score - a.score).map((x) => x.utility);
  }

  window.MultitoolIntents = { WORDS, split, hasAll, searchable, match };
})();
