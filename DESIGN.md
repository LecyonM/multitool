# DESIGN.md : Multitool

> **Puissance maximale derrière une simplicité maximale.**
> Un utilisateur qui n'a jamais ouvert Multitool doit pouvoir accomplir une tâche complexe dès la première utilisation, sans assistance extérieure. L'application porte la complexité, pas l'utilisateur.

## 1. Philosophie cognitive

Multitool réunit 63 outils, des centaines de réglages, des profils, des favoris, des surveillances, un historique, 18 styles et 2 langues. Le problème n'est pas le nombre de capacités, c'est le nombre de **décisions visibles au même instant**. Chaque écran est conçu autour d'une seule question :

| Écran | Une seule question | Réponse attendue |
|---|---|---|
| Accueil | « Que se passe-t-il et que faire maintenant ? » | Une action de départ évidente, l'état utile en un coup d'œil |
| Choix d'un outil | « Comment trouver ce que je veux faire ? » | Chercher par intention, pas mémoriser une catégorie |
| Page d'un outil | « Quels réglages me faut-il, et quel est le résultat ? » | Le minimum de champs, un bouton principal, le résultat lisible |
| Surveillances | « Qu'est-ce qui a changé ? » | Liste courte, état clair, action unique |
| Aide | « Comment réussir du premier coup ? » | Un exemple prêt à l'emploi, pas un manuel |

**Lois appliquées**
- **Hick** : moins de choix simultanés. La navigation propose un champ d'intention + une shortlist, jamais 63 outils d'un coup ; les options secondaires sont repliées jusqu'à ce qu'elles servent.
- **Fitts** : cibles généreuses (≥ 36 px de haut pour les actions, ≥ 40 px pour les éléments de liste), actions groupées près de leur contexte, bouton principal toujours au même endroit.
- **Gestalt** : proximité (4 px label/champ, 8 px intra-groupe, 16 px inter-groupes, 24 px entre sections), similarité (un seul langage de carte et de bouton), continuité (rail → liste → contenu).
- **Reconnaître plutôt que se souvenir** : libellés en langage naturel, exemples concrets, état toujours explicite, raccourcis affichés au bon endroit au lieu d'être à mémoriser.
- **Divulgation progressive** : avancé, profils, historique, export, comparaison et personnalisation n'apparaissent qu'au moment où ils deviennent utiles, sans jamais être supprimés.

## 2. Architecture de l'expérience

### 2.1 Accueil : « Prêt à l'emploi »
- **Premier lancement (onboarding en 1 question)** : « Avant tout : que voulez-vous accomplir ? » avec trois intentions en langage humain (comprendre ma machine, résoudre un problème, traiter des fichiers). Un clic ouvre l'outil correspondant et la question ne revient plus ; « Passer cette étape » laisse accéder à tout. Aucun tutoriel obligatoire, aucun blocage.
- **Un point focal** : une zone d'intention (« Que voulez-vous faire ? ») avec suggestion contextuelle selon l'état de la machine et l'historique réel. Un clic ouvre l'outil adapté.
- **Un résumé, pas un tableau de bord usine** : les alertes importantes d'abord (si aucune, une ligne sobre « Tout va bien »), puis 4 mesures clés dans une seule rangée compacte, puis « Reprendre » (derniers outils utilisés) et « Découvrir » (3 parcours guidés).
- **Personnalisation** reléguée dans un seul bouton discret, avec les mêmes tuiles qu'avant (aucune tuile ni donnée supprimée).

### 2.2 Navigation : « Intention, pas taxonomy »
- Le rail conserve Accueil, Suivi, familles et Réglages (repères connus, raccourcis inchangés).
- La liste des outils reste accessible, mais **une recherche d'intention** (mots-clés naturels, français et anglais, tolérance aux accents et fautes légères) met en avant les 5 meilleurs résultats avec leurdescription courte, avant les groupes par famille.
- Les favoris et l'historique récent remontent naturellement dans la recherche, sans créer de décision supplémentaire.
- `Ctrl+K` ouvre la palette de commandes enrichie : même moteur d'intention, suggestions selon l'usage, un seul objet `role="listbox"`.

### 2.3 Page d'un outil : « Le juste nécessaire »
- **Titre + une phrase** : ce que l'outil fait, en langage clair.
- **Champs essentiels d'abord** : les options `advanced` restent repliées derrière « Plus d'options » (déjà le cas, généralisé et rendu visible comme un seul lien calme), les cases à cocher secondaires regroupées.
- **Un seul bouton principal** (« Exécuter » / « Relancer » / « Démarrer l'écoute »), les actions rares (profils, favori, aide, historique, comparaison, export, surveiller) dans une barre d'actions secondaire compacte, à côté du résultat.
- **Résultat = héros** : pleine largeur, contraste fort, chiffres tabulaires, explications en texte clair, actions de copie/export à portée de main.
- **Retour d'action immédiat** : pendant l'exécution, pourcentage en chiffres + barre encadrée + phrase d'état ; après succès, résumé d'une ligne et bouton « Modifier » (comportement existant conservé) ; après erreur, message en français et champs rouverts.

### 2.4 Interface adaptative (sans profilage opaque)
- **Mémoire locale de l'usage** (`localStorage`, rien n'est envoyé) : outils récemment utilisés, familles fréquentées, niveau de maîtrise estimé par nombre de lancements réussis.
- **Débutant** (< 3 lancements) : une indication contextuelle courte sur la page d'outil (« Essayez cet exemple »), affichée une seule fois, fermable, jamais bloquante.
- **Habitué** : l'indication disparaît, la shortlist personnalise l'accueil et la recherche, les raccourcis restent disponibles mais discrets.
- **Aucune fonctionnalité n'est retirée à l'expert** : tout reste accessible au clavier et via `Ctrl+Maj+P`.

### 2.5 Accompagnement intelligent
- **Mini-tutoriels contextuels** : une seule bulle par écran, au bon moment, basée sur des données réelles de l'application (ex. « Cet outil a besoin d'une adresse : essayez 1.1.1.1 »), jamais une superposition de bienvenue.
- **Aide `?`** : l'exemple avant la théorie, avec bouton « Remplir l'exemple » quand la fiche fournit des valeurs, sans lancer l'outil à l'insu de l'utilisateur.
- **Micro-interactions** : transitions ≤ 180 ms, respect strict de `prefers-reduced-motion`, feedback visuel et textuel sur chaque action (copié, enregistré, exporté, erreur).

## 3. Tokens

### 3.1 Couleurs
Tout passe par les variables de `ui/css/style.css` et `ui/css/designs.css`. Les 18 styles, clair/sombre et contraste élevé restent disponibles.

| Jeton | Rôle | Contraste |
|---|---|---|
| `--bg` | Toile de fond | |
| `--surface` | Rail, liste, cartes, formulaires | ≥ 1 cran de luminosité par rapport à `--bg` |
| `--surface-2` | Puits des champs, cartes d'intention | distinct de `--surface`, sans bord appuyé |
| `--ink` | Titres, valeurs | ≥ 4,5:1 |
| `--ink-soft` | Libellés, descriptions, métadonnées | ≥ 4,5:1 |
| `--line` | Séparateurs | |
| `--field-line` | Contours de champs et boutons | ≥ 3:1 |
| `--accent` | Action principale, état actif | ≥ 4,5:1 avec `--on-accent` |
| `--on-accent` | Texte sur accent | ≥ 4,5:1 |
| `--accent-wash` | Survol, sélection douce | |
| `--danger` | Erreur, suppression | ≥ 4,5:1 |
| `--focus` | Anneau de focus | ≥ 3:1, distinct de `--accent` |
| `--read-*` | Afficheur de résultat | `--read-ink` ≥ 4,5:1 sur `--read-bg` |

**Style par défaut** : `classic` (bleu-ardoise calme, `--accent: #0f5c68` en clair, `#62c7bc` en sombre), sans néon ni grille vert fluo. Les 18 styles restent sélectionnables dans les réglages et le choix de l'utilisateur est conservé.

Couleurs d'appoint (protocoles, carte) dérivées de jetons, jamais en dur dans les composants. `--glow` jamais sur le texte de mesure. `data-contrast="more"` neutralise décors et lueurs, `--bw: 2px`, sélection pleine.

### 3.2 Typographie
Polices locales déjà embarquées (`ui/css/fonts.css`, OFL, hors ligne) : `--font-ui` pour l'interface, `--font-mono` pour valeurs et tableaux (`tabular-nums`), `--font-display` pour titres et métriques (poids 600 ou 700 uniquement).

| Jeton | Taille | Poids | Rôle |
|---|---|---|---|
| `--text-xs` | 12 px | 600 | Métadonnées, compteurs, uppercase `0.05em` |
| `--text-sm` | 13 px | 400 / 600 | Libellés, descriptions, navigation |
| `--text-base` | 15 px | 400 | Corps, champs, boutons |
| `--text-lg` | 18 px | 600 | Sous-titre, titre de dialogue |
| `--text-xl` | 24 px | 700 | Titre de page |
| `--text-2xl` | 32 px | 700 | Métrique principale |

Interlignes : 1,5 corps / 1,25 titres / 1,2 métriques. `text-wrap: balance` sur les titres, `max-width: 65ch` sur les textes d'aide.

### 3.3 Espacements
Échelle unique : **4, 8, 12, 16, 24, 32 px** (`--space-1` à `--space-6`).
- 4 px : label ↔ champ, icône ↔ texte
- 8 px : éléments d'un même groupe, actions adjacentes
- 16 px : entre groupes, entre formulaire et résultat, padding des cartes
- 24 px : entre sections, padding du contenu
- 32 px : marges extérieures sur grand écran

### 3.4 Rayons et ombres
`--radius` (0 à 12 px selon le style), `--radius-card: calc(var(--radius) + 4px)`, `--radius-pill: 999px`.
Ombres à deux couches, sobres : `--shadow-sm` (cartes), `--shadow-md` (menus), `--shadow-lg` (dialogues). Aucune ombre dans `forced-colors: active`.

## 4. États et accessibilité

| État | Visuel | Clavier / ARIA |
|---|---|---|
| Repos | bord `--field-line` | natif |
| Survol | `--accent-wash`, bord `--accent` | |
| Focus | `3px solid var(--focus)`, `offset: 2px` | `:focus-visible` conservé partout |
| Actif | trait `3px` + `--accent-wash` + poids 600, plein en contraste élevé | `aria-current` ou `aria-pressed` |
| Principal | `--accent` + `--on-accent`, poids 600 | un seul par vue |
| En cours | `opacity` ≥ 0,75 + « En cours… » | `disabled`, `aria-busy`, annonce `#announce` |
| Erreur | bord `--danger` + message texte | `aria-invalid`, `aria-describedby`, `#announce` |
| Menu | `--shadow-md`, item surligné | `aria-expanded`, `Escape` rend le focus, flèches |
| Dialogue | `--shadow-lg`, fondu ≤ 180 ms | `<dialog>.showModal()`, focus restauré |

- WCAG 2.1 AA vérifié sur `classic`, `terminal`, `nord`, `fluent` (clair/sombre + contraste élevé).
- Tab, Maj+Tab, Entrée, Espace, Échap, flèches, `Ctrl+K`, `Ctrl+Maj+P`, `Ctrl +/-/0`.
- Aucune information par la seule couleur ; `prefers-reduced-motion`, `forced-colors` respectés.
- Débutant comme expert : mêmes fonctions, charge visuelle adaptée.

## 4.1 Contrôles modernes (apple-design, Inspora, Refactoring UI)

- **Réponse immédiate** : le retour visuel arrive dès l'appui (`pointer-down` / `:active`, `scale(0.97)`, 120 ms `cubic-bezier(0.2, 0.8, 0.2, 1)`), jamais seulement au relâchement.
- **Contrôles doux** : rayon 10 px, champs sur `--surface-2` avec bord fin `--line`, passage au `--accent` au focus ; plus de bord épais ni de case carrée « années 80 ». Cases à cocher 20 px à coins arrondis 6 px avec coche dessinée en CSS, lisible en contraste élevé.
- **Matériaux et profondeur** : ombres diffuses à deux couches, surfaces translucides légères pour les menus flottants (`backdrop-filter`, désactivé en `prefers-reduced-transparency` et `prefers-contrast`), hauteur de cible ≥ 36 px (Fitts).
- **Typographie optique** : suivi resserré sur les grands titres (`-0.02em`), neutre sur le corps ; interligne décroissant avec la taille ; poids 600/700 pour les ancres.
- **Mouvement sobre** : amortissement critique sans rebond pour les entrées de menu, transitions ≤ 180 ms, `prefers-reduced-motion` coupe transformations et transitions.

## 5. Ce qui ne change pas

- 63 outils, 18 styles, français/anglais, aide illustrée, profils, favoris, surveillances, historique clair/chiffré, exports PDF/CSV/JSON/SVG, géomap, treemap, visionneuses en direct, impression, mode portable.
- Identifiants DOM, gestionnaires et raccourcis existants conservés ; aucun appel Rust modifié.
- Captures d'aide existantes conservées (régénérées uniquement si l'écart devient visible).
