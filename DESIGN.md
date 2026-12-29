# DESIGN.md : Multitool

> **Puissance maximale derrière une simplicité maximale.**
> Un utilisateur qui n'a jamais ouvert Multitool doit pouvoir accomplir une tâche complexe dès la première utilisation, sans assistance extérieure. L'application porte la complexité, pas l'utilisateur.

## 1. Direction artistique 2026 : « Lumière calme »

L'application doit inspirer le calme et la confiance d'un objet du quotidien bien fini : beaucoup d'air, une lumière douce, une seule couleur qui guide l'action, des formes arrondies et des profondeurs discrètes. Le style « atelier de précision » de la première itération gardait trop de traits, de cadres et de bandes colorées : la nouvelle direction les remplace par des surfaces, des espacements et de la hiérarchie typographique.

**Références de travail**
- `apple-design` (Emil Kowalski) : réponse immédiate à l'appui, matière translucide pour la navigation, typographie optique, mouvements amortis et interruptibles.
- `Refactoring UI` et `ui-redesign` : hiérarchie par la taille, le poids et le contraste plutôt que par les bordures ; une seule action principale par écran ; divulgation progressive.
- Inspora (galerie d'inspiration) et Hyperframes (rythme, mouvement) : composition éditoriale, titres amples, cartes généreuses, animations sobres au service du sens.

**Principes visuels**
1. **Le vide est un matériau.** Une toile neutre, des cartes blanches espacées de 16 à 24 px, jamais de contenu qui touche un bord.
2. **Une seule couleur d'action.** Un bleu cobalt calme signale ce qui se clique et ce qui est actif. Le reste est encre et gris.
3. **Moins de traits.** Les séparateurs sont des fils de 1 px très clairs ; les cartes se lisent par leur lumière et leur ombre, pas par un cadre.
4. **Des formes douces.** Grands rayons sur les cartes (20 px), pilules pour les boutons et la recherche, cases à cocher arrondies, jauges en trait fin.
5. **La typographie porte la hiérarchie.** Titres amples et resserrés, corps aéré, chiffres tabulaires, métadonnées calibrées.
6. **Le mouvement confirme, il ne décore pas.** Pression visible dès l'appui (`scale(0.97)`), survols fondus en 150 ms, élévation légère des cartes cliquables.

## 2. Architecture de l'expérience

### 2.1 Accueil : une question, une réponse
- **Premier lancement** : l'écran d'accueil s'ouvre sur une carte d'accueil chaleureuse, « Avant tout : que voulez-vous accomplir ? », avec trois intentions illustrées (comprendre ma machine, résoudre un problème, traiter des fichiers ou du texte). Un clic ouvre le bon outil ; « Passer cette étape » laisse explorer. La question ne revient plus.
- **La barre latérale disparaît sur l'accueil.** Seul reste le rail de navigation ; le contenu occupe toute la largeur et se centre (1100 px). La recherche s'ouvre depuis le champ « Rechercher… » de l'en-tête ou par `Ctrl+K`, et fait apparaître la liste latérale à la demande.
- **Ensuite** : la carte « Par où commencer ? » propose une action recommandée (pilule pleine) et trois raccourcis, puis les derniers outils utilisés. En dessous, quatre mesures clés, les alertes, les derniers résultats et les disques.
- **Personnalisation** : toujours dans un bouton discret, « Tuiles », en bas de la barre d'icônes, avec les mêmes tuiles qu'avant.

### 2.2 Navigation : une famille à la fois
- **Rail** (72 px) : logo, Accueil, Suivi, une icône par famille, Réglages, version. Fond translucide, élément actif sur pastille teintée, plus de barre latérale décorative.
- **Liste des outils** : visible uniquement quand on explore un outil ou une famille. Titres de groupe discrets en petites capitales, items sur 38 px de haut, sélection en bleu sur fond teinté.
- **Recherche par intention** (`Ctrl+K`) : mêmes suggestions naturelles, dans un panneau temporaire quand on vient de l'accueil.
- **Palette de commandes** (`Ctrl+Maj+P`) inchangée dans ses fonctions, habillée du même matériau.

### 2.3 Page d'un outil : le juste nécessaire
- **Titre ample + une phrase claire.** L'aide `?` et le favori sont deux boutons ronds discrets à droite du titre.
- **Formulaire en carte blanche** : champs essentiels d'abord, options `advanced` repliées derrière « Plus d'options ». Les cases à cocher sont des lignes souples, faciles à viser.
- **Un bouton principal** en pilule pleine (« Exécuter »), les actions secondaires en pilule douce ou en texte discret.
- **Résultat = héros** : carte blanche lumineuse (et non plus un pavé sombre), titre « Résultat » en petites capitales avec pastille de couleur, valeurs en chiffres tabulaires, actions Copier / Exporter / Comparer à portée de main.
- **Retour immédiat** : pourcentage et barre fine pendant l'exécution, résumé d'une ligne et « Modifier » après succès, message en français et champs rouverts après erreur.

### 2.4 Interface adaptative (sans profilage opaque)
- **Mémoire locale de l'usage** (`localStorage`, rien n'est envoyé) : outils récents, familles fréquentées, niveau estimé par le nombre de lancements réussis.
- **Débutant** (< 3 outils essayés) : une seule indication courte sur la page d'un outil, fermable, jamais bloquante.
- **Habitué** : l'indication disparaît, la recommandation s'appuie sur l'usage réel.

### 2.5 Accompagnement intelligent
- **Aide `?`** : l'exemple avant la théorie, bouton « Remplir l'exemple » sans lancer l'outil.
- **Micro-interactions** : transitions ≤ 200 ms, `prefers-reduced-motion`, `prefers-reduced-transparency` et contraste élevé respectés.

## 3. Jetons

Tous les composants passent par les variables de `ui/css/style.css` (valeurs par défaut) et `ui/css/designs.css` (17 styles alternatifs). Les 18 styles, clair/sombre et le contraste élevé restent disponibles.

### 3.1 Couleurs (style par défaut « Multitool », thème clair)

| Jeton | Valeur | Rôle |
|---|---|---|
| `--bg` | `#f5f5f7` | Toile de fond neutre et froide |
| `--surface` | `#ffffff` | Cartes, formulaires, menus |
| `--surface-2` | `#f2f2f5` | Puits des champs, survols, lignes de réglage (dans les 17 autres styles : déduit de leurs couleurs) |
| `--ink` | `#1d1d1f` | Titres, valeurs (contraste 15,5:1 sur `--bg`) |
| `--ink-soft` | `#6e6e73` | Libellés secondaires (5,1:1 sur blanc, 4,5:1 sur `--surface-2`) |
| `--line` | `#e3e3e8` | Fils séparateurs |
| `--field-line` | `#86868b` | Bord des champs (3,6:1 sur blanc) |
| `--accent` | `#0a66c2` | Action principale, sélection, lien (5,7:1 avec le blanc) |
| `--on-accent` | `#ffffff` | Texte sur accent |
| `--accent-wash` | `#eaf2fc` | Fond teinté de sélection |
| `--danger` | `#b3261e` | Erreur, suppression (6,5:1) |
| `--focus` | `#0a66c2` | Anneau de focus (halo de 3 px + contour) |
| `--read-bg` | `#ffffff` | Carte de résultat |
| `--read-ink` | `#1d1d1f` | Valeurs du résultat |
| `--read-soft` | `#5f6368` | Libellés du résultat |
| `--read-line` | `#e8e8ed` | Séparateurs du résultat |
| `--read-danger` | `#b3261e` | Erreur dans le résultat |
| `--read-border` | `#e3e3e8` | Bord de la carte de résultat |

**Thème sombre** (mêmes rôles, gris graphite neutre, plus de bleu nuit) : `--bg #101113`, `--surface #1a1b1e`, `--surface-2 #24262b`, `--ink #f5f5f7`, `--ink-soft #a6a6ad`, `--line #2f3137`, `--field-line #7d8089`, `--accent #7cb0ff`, `--on-accent #0a1a33`, `--accent-wash #1c2940`, `--danger #ff8078`, `--focus #9dc2ff`, `--read-bg #17181b`, `--read-ink #f5f5f7`, `--read-soft #a6a6ad`, `--read-line #2f3137`, `--read-border #2a2c31`.

**Thème par défaut : clair.** Le sombre reste à un changement dans Réglages (ou suit le système en mode « Automatique »). Contraste élevé : conservé tel quel (noir sur blanc ou blanc sur noir, accent franc, traits de 2 px).

Les surfaces translucides (rail, menus, dialogue d'aide, notification de mise à jour) utilisent `color-mix(in srgb, var(--surface) 78%, transparent)` et `backdrop-filter: blur(24px) saturate(160%)`, désactivés sous `prefers-reduced-transparency` et en contraste élevé.

### 3.2 Typographie
Pile système d'abord (`Segoe UI Variable Text`, `Segoe UI`, `system-ui`), polices embarquées conservées pour les 17 autres styles. Le mono reste réservé aux valeurs techniques, tableaux et résultats.

| Jeton | Taille | Graisse | Usage |
|---|---|---|---|
| `--text-xs` | 12 px | 600 | Métadonnées, titres de tuile en capitales (`0.06em`) |
| `--text-sm` | 13,5 px | 400 / 600 | Descriptions, navigation, aides |
| `--text-base` | 15 px | 400 | Corps, champs, boutons |
| `--text-lg` | 18 px | 600 | Sous-titres, titres de dialogue |
| `--text-xl` | 24 px | 700 | Titres de section, titre d'outil |
| `--text-2xl` | 32 px | 700 | Titre d'accueil, métriques |

Titres : `letter-spacing: -0.02em` à `-0.03em`, `line-height: 1.1` à `1.2`, `text-wrap: balance`. Corps : `line-height: 1.5`. Métadonnées : `font-variant-numeric: tabular-nums`.

### 3.3 Espacements
Échelle unique : **4, 8, 12, 16, 20, 24, 32, 40 px**.
- 4 px : icône ↔ texte, label ↔ champ (2 à 4 px)
- 8 px : éléments d'un groupe, actions adjacentes
- 16 px : écart entre cartes, entre formulaire et résultat
- 20 à 24 px : padding intérieur des cartes
- 32 à 40 px : marges de page sur grand écran

### 3.4 Rayons, ombres, profondeur
- `--radius: 12px` (champs, boutons secondaires), pilules `999px` (boutons, recherche, badges), cartes `--radius-card: 20px`, cartes d'accueil `24px`.
- `--shadow-sm`: `0 1px 2px rgb(0 0 0 / 0.04), 0 8px 24px -12px rgb(0 0 0 / 0.12)`.
- `--shadow-md`: `0 12px 32px -8px rgb(0 0 0 / 0.16), 0 2px 6px rgb(0 0 0 / 0.05)`.
- `--shadow-lg`: `0 32px 64px -16px rgb(0 0 0 / 0.28), 0 8px 20px -8px rgb(0 0 0 / 0.12)`.
- Élévation : cartes au repos `sm` ; cartes cliquables (choix d'accueil) qui se soulèvent de 2 px au survol ; menus et palette `md` ; aides et dialogues `lg`. Aucune ombre en `forced-colors`.

### 3.5 Mouvement (inspiré des « deck cards » d'Inspora)

- **Entrée en éventail** : à l'arrivée sur l'accueil, l'onboarding, les suggestions et les tuiles se posent une à une (22 px de montée, `scale(0.95)`, légère rotation alternée, 45 ms d'écart, 480 ms, courbe `cubic-bezier(0.2, 0.8, 0.2, 1)`). Rejoué au retour d'un outil vers l'accueil.
- **Onboarding stable** : le choix d'intention n'est plus reconstruit à chaque rafraîchissement des tuiles (toutes les 2 s) ; survol, focus et animation restent fluides.
- **Main de cartes au survol** : la carte survolée se soulève de 4 px, les autres s'inclinent (`scale(0.975)`, opacité 0,78) ; à l'appui, `scale(0.97)`.
- **Carte de progression en pile** : le panneau « Progression » est posé sur deux cartes fantômes (ombres en décalage), chiffre 46 px, barre fine en pilule avec reflet qui balaie le remplissage ; durée inconnue : aller-retour conservé.
- **Naissance depuis le déclencheur** : menus (`mt-pop-in`, 160 ms, origine en haut à droite ou à gauche pour les outils en direct), dialogues et fond assombri (180 ms), toast de mise à jour (280 ms, montée de 14 px).
- **Résultat** : chaque nouveau relevé entre en fondu montant (240 ms).
- **Détails** : tuiles éclaircies au survol sans déplacement, halo doux au focus des champs et cases, interrupteur animé 160 ms, barres de défilement fines, sélection teintée accent.
- **Accessibilité** : `prefers-reduced-motion` supprime toutes ces animations et transitions ; en contraste élevé, la progression reprend fond, bordure et remplissage francs, sans ombres ni reflet.
- Tout le mouvement est réservé au style par défaut « Multitool » (bloc `:root[data-design="classic"]`), les styles alternatifs gardent leur propre rythme.

### 3.6 Verre dépoli (inspiré des « glassmorphic menus » d'Inspora)

- **Fond d'ambiance** : quatre halos radiaux doux derrière l'interface, bleu `#5fb0ff` 26 %, abricot `#ffae72` 22 %, menthe `#5fdcb6` 22 %, lavande `#a98cff` 24 % sur `#f5f5f7` ; en thème sombre, bleu `#3b82f6` 34 %, orange `#f97316` 22 %, sarcelle `#14b8a6` 26 %, violet `#8b5cf6` 32 % sur `#101113`.
- **Voile de lisibilité** : la zone de travail (`.main`) reçoit `--veil`, `#f5f5f7` à 86 % (78 % en sombre), pour que le texte conservé hors carte garde son contraste AA (texte secondaire ≥ 4,53:1, accent ≥ 5,08:1) ; le verre s'exprime pleinement sur le rail, la liste des outils et les menus.
- **Matière** : `--glass` (surface à 62 %, 60 % en sombre), `--glass-strong` (82 %) pour les dialogues et le toast, flou `blur(28px) saturate(190%)`, `--glass-line` (liseré blanc 62 %, 12 % en sombre), `--glass-hi` (reflet interne en haut), `--glass-sheen` (dégradé irisé blanc vers bleu, abricot, menthe), ombre en quatre couches avec anneau d'un pixel.
- **Panneaux concernés** : `.settings-menu` (et le panneau « Tuiles »), `.pop-menu`, `.link-menu`, `.palette-dialog`, `.confirm-dialog`, `.help-dialog`, `.update-toast`, `.rail`, `.sidebar`. Le fond des dialogues s'assombrit à 34 % et floute à 8 px (50 % en sombre).
- **Mouvement** : `mt-glass-in` (opacité 0, translation 8 px, échelle 0,94, flou 8 px, 200 ms) depuis le déclencheur ; entrées `mt-row-in` en cascade de 24 ms (plafond 96 ms).
- **Repli** : transparence réduite ou contraste élevé rendent les surfaces opaques, sans flou ni ombre ; `prefers-reduced-motion` coupe animations et cascade. Les 17 styles alternatifs ne reçoivent ni ambiance ni verre.

### 3.7 Panneaux liés et rail dynamique (inspirés des « linked panels » d'Inspora)

- **Principe** : des panneaux soudés en une seule forme, aux coutures pincées en cou concave (coins de couture à 27 px, dos à dos, qui creusent la silhouette aux jonctions). Tirer une pièce étire le cou ; la relâcher la fait claquer en place, avec les ressorts `--spring: cubic-bezier(0.34, 1.45, 0.5, 1)` et `--spring-soft: cubic-bezier(0.3, 1.2, 0.45, 1)`.
- **Formulaire + résultat** : une seule pile (`.main .workspace`, écart forcé à 0 en fin de bloc pour primer sur l'écart de base, une seule ombre portée par le résultat). Pendant le calcul, `.is-pulling` tire le résultat de 22 px vers le bas ; le cou (`.readout::before`, langue de 170 px en dégradé surface vers fond de résultat, bordures `--field-line`) remplit l'écart au centre ; à la fin, retour élastique en 340 ms.
- **Choix d'accueil** : les trois intentions forment une bande liée (rayons 20/27 px aux jonctions, écart 10 px) ; la pièce survolée ou focalisée se soulève de 7 px en `scale(1.02)`, les voisines reculent en `scale(0.965)`, l'appui claque en `scale(0.97)` ; en une colonne (< 760 px), retour à trois cartes pleines.
- **Rail dynamique** : une pastille unique (`.rail-glider`) glisse entre les icônes actives (`aria-current` prioritaire sur `data-current`) en s'étirant dans le sens du trajet avec dépassement (460 ms, `syncRailGlider` dans `app.js`) ; `.rail-ghost` suit le survol et le focus clavier en plus léger et plus rapide ; l'icône destinataire fait un saut sec (`scale(0.8) rotate(-6deg)` → `scale(1.3) rotate(4deg)` → repos) ; les pièces fixes du rail entrent en cascade au démarrage (`mt-rail-in`).
- **Vues directionnelles** : `animateViewIn` fait entrer accueil, Suivi et page d'outil depuis le côté du rail (avant) ou en retour (arrière), avec dépassement de ressort sur 380 ms ; la liste des outils s'étire depuis le rail (`mt-side-in`, origine à gauche).
- **Repli** : `prefers-reduced-motion` soude sans écart ni cou et rend les pastilles instantanées ; le contraste élevé garde la pastille pleine sans ombre, sans fantôme ni cou. Les 17 styles alternatifs gardent leurs fonds propres.

## 4. États et accessibilité

| État | Visuel | Clavier / ARIA |
|---|---|---|
| Repos | surface pleine ou puits `--surface-2`, bord `--field-line` pour les champs | natif |
| Survol | fond `color-mix(ink 5%)` ou `--accent-wash`, bord `--ink-soft` | |
| Focus | halo `0 0 0 3px color-mix(accent 30%)` + contour 2 px `--focus` | `:focus-visible` partout |
| Actif | `scale(0.97)` dès l'appui, 120 ms | `aria-pressed` / `aria-current` |
| Principal | pilule `--accent`, texte `--on-accent`, ombre teintée | un seul par vue |
| En cours | `opacity` ≥ 0,75, texte « En cours… » | `disabled`, `aria-busy`, `#announce` |
| Erreur | bord `--danger`, message texte, `#announce` | `aria-invalid`, `aria-describedby` |
| Menu | panneau translucide `--shadow-md`, origine au déclencheur | `aria-expanded`, `Escape`, flèches |
| Dialogue | `--shadow-lg`, fondu 180 ms | `<dialog>.showModal()`, focus restauré |

- WCAG 2.1 AA vérifié sur le style par défaut (clair, sombre, contraste élevé) : textes ≥ 4,5:1, composants ≥ 3:1.
- Tab, Maj+Tab, Entrée, Espace, Échap, flèches, `Ctrl+K`, `Ctrl+Maj+P`, `Ctrl +/-/0`.
- Aucune information par la seule couleur ; `prefers-reduced-motion`, `prefers-reduced-transparency`, `forced-colors` respectés.

## 5. Ce qui ne change pas

- 63 outils, 18 styles, français/anglais, aide illustrée, profils, favoris, surveillances, historique clair/chiffré, exports PDF/CSV/JSON/SVG, géomap, treemap, visionneuses en direct, impression, mode portable.
- Identifiants DOM, gestionnaires et raccourcis existants conservés ; aucun appel Rust modifié.
- Captures d'aide existantes conservées.
