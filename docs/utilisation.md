# Utilisation

Retour à l'[accueil](../README.md).

Décrivez ce que vous voulez faire dans le champ « Que voulez-vous faire ? » (`Ctrl+K`), ou dans le champ « Rechercher… » de l'accueil : les outils correspondants remontent avec une phrase d'usage, sans avoir à connaître leur famille ni leur nom exact. Vous pouvez aussi choisir une famille dans la barre d'icônes, un outil dans la liste, remplir ses réglages, puis cliquer sur « Exécuter » (ou `Ctrl+Entrée`). Le résultat s'affiche sous les réglages.

**Premier lancement** : une question « Avant tout : que voulez-vous accomplir ? » propose trois intentions (comprendre sa machine, résoudre un problème, traiter des fichiers) et ouvre l'outil correspondant ; « Passer cette étape » laisse accéder à tout, et la question ne revient plus. Le style par défaut est « Multitool (par défaut) », en **thème clair** ; les 18 styles et le thème sombre restent au choix dans les réglages.

**Accompagnement** : à vos premiers lancements, une indication courte explique la page d'un outil et le bouton « Remplir cet exemple » de l'aide (`?`) prépare les champs sans lancer l'outil. Elle disparaît dès que vous prenez l'habitude ; tout reste accessible à tout moment. Vos outils récents et vos familles favorites adaptent les suggestions de l'accueil et de la recherche, en local sur la machine (aucune donnée envoyée).

## Interface et modes d'affichage

- **Tableau de bord** (écran d'accueil, aussi via « Accueil » ou le logo, en haut de la barre d'icônes) : un bloc « Par où commencer ? » propose une action recommandée (pilule pleine) et des raccourcis adaptés à votre usage et à l'état de la machine ; en dessous, tuiles processeur, mémoire, réseau, activité et disques mises à jour toutes les 2 secondes ; **Alertes** (disque ou mémoire presque pleins, audit avec points graves, certificat non fiable, fichier suspect, mise à jour) ; **Derniers résultats** des outils lancés depuis l'ouverture ; raccourcis. Les résultats et alertes d'outils sont gardés pour la session en cours seulement.
  **Tuiles** : ce bouton, en bas de la barre d'icônes au-dessus de « Réglages », est présent sur toutes les pages. Il ouvre, par-dessus la page et sans la décaler, un panneau où l'on coche les tuiles à afficher et où l'on change leur ordre avec « Monter » et « Descendre » (clavier compris) ; le choix est gardé sur l'ordinateur, « Rétablir l'affichage par défaut » revient à l'origine.
- **Barre d'icônes** (à gauche, translucide) : Accueil, Suivi (les surveillances), une icône par famille d'outils, puis Tuiles (personnaliser le tableau de bord) et Réglages en bas. Choisir une famille change la liste voisine, pas la page ouverte ; la page ouverte est sur une pastille pleine, la famille de l'outil ouvert sur un fond teinté.
- **Liste des outils** : sur l'accueil et dans Suivi, seul le rail est visible et le contenu occupe toute la largeur. La liste apparaît dans la page d'un outil, ou temporairement dès qu'on cherche depuis l'accueil (`Ctrl+K`, champ « Rechercher… ») ou qu'on choisit une famille ; `Échap` ou un clic à côté la referme. Elle montre les outils de la famille choisie, avec une recherche par intention dans toutes les familles : mots naturels, description et nom, avec jusqu'à cinq suggestions accompagnées de leur phrase d'usage. Les outils marqués d'une étoile forment une famille « Favorites », en tête.
- **Menus en verre dépoli** (style « Multitool ») : le menu des réglages, le panneau « Tuiles », les menus déroulants (Exporter, Profil, liens), la palette de commandes, les boîtes de confirmation, l'aide et le toast de mise à jour sont translucides, avec un flou large et un liseré lumineux ; l'arrière-plan laisse deviner la page, le texte reste lisible. Ce verre se fige en surfaces opaques si « Réduire la transparence » est actif ou en contraste élevé ; les 17 autres styles gardent leurs menus.
- **Panneaux liés et barre d'icônes dynamique** (style « Multitool ») : sur la page d'un outil, le formulaire et le résultat forment une seule pile soudée ; pendant le calcul, le résultat se décolle légèrement en s'étirant, puis revient en place quand le résultat arrive. Les trois choix du premier écran forment une seule bande dont la pièce survolée se soulève. Dans la barre d'icônes, la pastille de la page active glisse d'icône en icône au lieu de sauter, une seconde pastille douce suit le pointeur, et chaque changement de vue entre avec un léger ressort depuis la barre. Tout se calme si « Réduire les animations » est actif.
- **Langue** : le sélecteur « Langue » du menu des réglages (ou la commande « Passer l'interface en anglais » de la palette) bascule entre le **français** (par défaut) et l'**anglais**. La fenêtre se recharge : le résultat affiché est perdu, mais les réglages, favoris, profils et surveillances sont conservés. L'interface, tous les outils et toutes les fiches d'aide (« ? ») sont disponibles en anglais ; seules les captures d'écran de l'aide montrent l'interface française, et cette documentation reste en français. Une surveillance garde la langue de sa création.
- **Palette de commandes** (`Ctrl+Maj+P`) : tapez ce que vous voulez faire (mots naturels, sans accents) pour ouvrir un outil, changer de thème, de style ou de taille, activer le contraste élevé, ou agir sur l'outil affiché
  (exécuter, copier, exporter en PDF/CSV/JSON, aide, comparer). Flèches pour choisir, `Entrée` pour valider, `Échap` pour fermer.
- **Réglages en haut, résultat dessous**, toujours dans cet ordre et sur toute la largeur. Les réglages secondaires de certains outils sont rangés dans un bloc « options facultatives » à déplier (il s'ouvre tout seul si l'une d'elles est utilisée).
  Après une exécution réussie, les réglages se replient sur une ligne qui les résume, avec « Modifier » et « Relancer » ; en cas d'erreur, ils restent dépliés.
- **Résultat** : un bouton « Copier le résultat » (il copie tout le résultat ; pour « Convertisseur de formats », seulement le contenu converti ; pour « Lecteur de QR codes », seulement le texte lu dans le code, sauf s'il renferme un secret masqué).
  `Ctrl+Entrée` lance l'utilitaire depuis n'importe quel champ.
- **Barre d'avancement** : pendant l'exécution d'un utilitaire qui signale sa progression, l'afficheur montre le
  pourcentage, une barre et un message (taille, vitesse, temps restant). Elle reste lisible dans les quatre
  modes d'affichage (noir sur blanc et blanc sur noir en contraste élevé). Pour les lecteurs d'écran, la barre est
  exposée comme barre de progression ; le début et la fin de l'exécution sont annoncés.
- **Mémoire de session** : chaque utilitaire garde en mémoire, tant que le logiciel reste ouvert, ce que vous y avez saisi,
  son dernier résultat et ses 10 dernières exécutions. Lancez un scan réseau, passez au scanner de ports, revenez : le résultat est
  toujours là, sans relancer. Un scan commencé puis quitté en cours de route se termine en arrière-plan et son résultat vous
  attend dans son onglet (jamais affiché dans un autre). À partir de deux exécutions, un menu « Dernier : 22:44:33 : … » au-dessus
  du résultat permet de revenir à une exécution précédente ; l'export PDF et la copie portent sur celle qui est affichée.
  Rien n'est écrit sur le disque : tout disparaît à la fermeture complète du logiciel.
- **Outils en direct** (capture de paquets, ping continu, récepteur syslog, moniteur de performances) : le bouton porte le nom de l'action (« Démarrer la capture », « Démarrer le ping », « Démarrer l'écoute », « Démarrer le suivi ») et l'afficheur se transforme en **flux en direct** pleine largeur
  (tableau qui se remplit tout seul, traduction du paquet choisi, filtre, synthèse, exports). Détail dans
  [Capture de paquets en direct](outils.md#capture-de-paquets-en-direct). Naviguer au clavier : Tab jusqu'au tableau, flèches pour changer de ligne.
- **Mise à jour** : au lancement, un bandeau en bas de la fenêtre signale qu'une version plus récente est publiée sur GitHub et propose de la
  télécharger ou de repousser. Voir [Mises à jour](installation.md#mises-à-jour). La version installée est affichée en bas de la barre d'icônes.
- **Champ dossier** : bouton « Parcourir… » (boîte de dialogue du système) ; le dernier dossier choisi est mémorisé
  pour chaque utilitaire.
- **Familles** : affichées en anglais, volontairement (Network, Internet, Security, System, Files, Text) ; la dernière choisie est mémorisée.
- **Aide « ? »** : à droite du titre de chaque outil, l'icône « ? » ouvre une fenêtre avec le mode d'emploi, un exemple et une capture de l'outil, qui prend le style, le thème et le contraste que vous avez choisis.
  Quand l'exemple comporte des valeurs, le bouton « Remplir cet exemple » les recopie dans le formulaire sans lancer l'outil.
  Elle se ferme avec la croix, `Échap` ou un clic en dehors.
- **Ordre des outils** : dans chaque catégorie, ils suivent un ordre de travail (ex. Réseau : « Informations sur ma connexion » d'abord, car ses résultats servent aux autres outils).
- **Réglages** : le bouton en bas de la barre d'icônes regroupe les réglages ci-dessous (Échap ou un clic ailleurs referme le menu).
  - **Taille du texte et des tableaux** : 75 à 125 % par pas de 5 %. La fenêtre garde sa taille, le contenu grossit ou rétrécit à l'intérieur. Raccourcis `Ctrl` + `+` / `-`, `Ctrl` + `0` pour revenir à 100 %.
  - **Mode** : Clair (par défaut), Sombre ou Automatique (suit le système).
  - **Style** : 18 styles au choix (couleurs, police et décor) : Multitool (par défaut, direction « Lumière calme »), Terminal, Ambre, Nord, Blueprint, Solarisé, Gruvbox,
    Tokyo, Synthwave, Cyberpunk, Red Team, Salle de supervision, Carbone, Suisse, Papier, Monokai, Nocturne et Fenêtre. Chaque style existe
    en clair et en sombre ; le choix est mémorisé.
  - **Contraste élevé** : interrupteur du menu, combinable avec le mode clair ou sombre et avec chaque style. Les décors sont coupés, la police et l'accent du style sont conservés (accent à 8:1 minimum).
    - Clair + contraste : noir sur blanc, bleu profond, traits de 2 px.
    - Sombre + contraste : blanc sur noir, jaune signal, anneau de focus cyan.
    - L'élément sélectionné est plein et l'interrupteur change de position : l'état ne dépend jamais de la seule couleur.
    - Au premier lancement, le contraste suit le réglage du système (`prefers-contrast`) ; le choix est ensuite mémorisé.
- Navigation complète au clavier, focus toujours visible, lien « Aller au contenu », annonces pour lecteurs d'écran.
- **Tableaux** : chaque tableau a une légende lue par les lecteurs d'écran (« 12 lignes, 5 colonnes »), des en-têtes de colonne associés aux cellules et une zone de défilement accessible au clavier. Dans un tableau à cases à cocher, `↑` / `↓` passent d'une case à l'autre (`Début` / `Fin` : première et dernière, la case d'en-tête cochant ou décochant tout) et `Espace` coche ; chaque case annonce sa ligne (« Sélectionner 5, 0.0.0.0, publicite.exemple.com »). Le nombre de lignes cochées est annoncé.
- Limite : testé au clavier et par le code de l'interface, **pas avec un vrai lecteur d'écran** (NVDA, VoiceOver, Orca) faute d'y avoir accès ici.
- Compatible avec le mode « Contraste » de Windows (couleurs forcées).

## Historique, comparaison et liens entre outils

- **Historique conservé** : les 5 derniers résultats de chaque outil sont gardés d'un lancement à l'autre (stockage local de l'application, rien n'est envoyé).
  Ils apparaissent dans la liste d'historique de l'outil, avec la date quand ils ne sont pas d'aujourd'hui, et dans « Derniers résultats » du tableau de bord.
  Un résultat de plus de 250 000 caractères (capture de paquets, très gros inventaire) n'est pas conservé. Effacer les données du site dans le navigateur de
  l'application les supprime.
- **Régler l'historique** : bouton « Réglages » (en bas de la barre d'icônes), rubrique « Historique des résultats ». Trois choix pour la conservation d'un lancement à l'autre :
  - **Conservé** (par défaut) : 5 résultats par outil, lisibles dans le stockage local de l'application ;
  - **Conservé et chiffré** : les résultats d'un scan réseau, d'un audit ou d'un journal en disent long sur une machine ; chiffrés, ils ne sont lisibles qu'avec un **mot de passe** (8 caractères au moins) demandé à chaque lancement. Chiffrement AES-GCM 256 bits, clé dérivée du mot de passe par PBKDF2-SHA-256 (600 000 itérations, sel aléatoire), chaque résultat lié à son outil. Le mot de passe n'est enregistré nulle part : **s'il est oublié, les résultats chiffrés ne se récupèrent pas**, ils s'effacent (« Mot de passe oublié… » dans la boîte de saisie, puis l'historique repart de zéro, en clair). « Continuer sans l'historique » ouvre l'application sans déchiffrer : rien n'est lu ni écrit tant qu'on ne déverrouille pas (bouton « Déverrouiller… » du menu). « Changer le mot de passe… » rechiffre les résultats. Revenir à « Conservé » demande confirmation et réécrit les résultats en clair ;
  - **Non conservé** : rien n'est écrit sur le disque, les résultats ne durent que jusqu'à la fermeture (les résultats déjà conservés sont effacés, après confirmation).

  « Effacer l'historique conservé… » supprime les résultats de tous les outils (ceux de la session en cours restent affichés jusqu'à la fermeture). Ce chiffrement protège les résultats **au repos** : il ne protège pas contre un programme qui lirait la mémoire de Multitool pendant qu'il tourne, ni contre quelqu'un qui connaît le mot de passe.
- **Comparer avec le relevé précédent** : bouton au-dessus du résultat, proposé quand le même outil a déjà tourné avec les **mêmes réglages**. Il liste ce qui est
  nouveau (+), disparu (−) ou modifié (~) : une machine apparue sur le réseau, un port qui s'est ouvert, un disque qui a rempli. Le signe et le mot sont écrits
  en plus de la couleur.
- **Envoyer vers un autre outil** : à côté d'une adresse IP, d'un nom de domaine ou d'une adresse MAC dans un résultat, le bouton « ↗ » propose les outils adaptés
  (scanner de ports, ping, traceroute, Whois, certificat TLS, en-têtes HTTP, requêtes DNS, client SNMP, et testeur de messagerie pour un nom de domaine ; fabricant MAC et Wake-on-LAN pour une MAC). L'outil s'ouvre avec le champ rempli ;
  **rien n'est lancé tout seul**.

## Surveillances (en arrière-plan)

Multitool peut **relancer un outil tout seul** à intervalle régulier et vous **prévenir quand quelque chose change** : un nouvel appareil sur le réseau, un port qui s'ouvre, un programme qui s'installe, un certificat qui approche de sa fin, un serveur qui ne répond plus.

- **Créer une surveillance** : ouvrez un outil, réglez-le comme d'habitude, lancez-le une fois pour voir son résultat, puis cliquez sur **« Surveiller… »** (à côté de « Lancer »). La boîte demande :
  - **Relancer toutes les** : de 1 minute à 7 jours ;
  - **Prévenir quand** :
    - *une ligne apparaît ou disparaît du tableau* : la première colonne identifie chaque ligne (adresse, nom du programme…) ; quand elle se répète d'une ligne à l'autre (comme « TCP » partout), c'est la ligne entière qui sert de repère ; proposé d'office quand le résultat est un tableau ;
    - *un chiffre de la synthèse change* : les valeurs du haut du résultat (nombre de machines, de ports…) ; proposé d'office sinon ;
    - *l'outil échoue ou se rétablit* : par exemple un serveur qui ne répond plus (un seul message à la panne, un seul au retour) ;
    - *un mot apparaît ou disparaît du résultat* : le mot est à saisir (par exemple « expiré »).
  
  Les valeurs qui varient sans cesse d'une ligne à l'autre (latence, compteurs) **ne déclenchent rien** avec « une ligne apparaît ou disparaît ». La première exécution sert de **référence** : seuls les changements suivants préviennent.
- **Outils surveillables** (lecture seule, rien n'est modifié sur la machine) : Informations sur ma connexion, Diagnostic réseau, Test DNS, Analyseur Wi-Fi, Test de l'heure, Détecteur de DHCP, Scanner de réseau, Voisins réseau (ARP), Scanner de ports, Ports en écoute, Requêtes DNS, Testeur de messagerie, Découverte d'appareils, En-têtes HTTP, Whois, Géolocalisation IP, Test de fuite, Audit de sécurité, Certificat TLS, Fiche de la machine, Gestionnaire de démarrage, Journaux d'événements, Désinstalleur. Les outils qui modifient quelque chose, qui tournent en continu (capture, ping continu, syslog) ou qui demandent un champ confidentiel (client SNMP) n'ont pas le bouton.
- **Voir et gérer** : le bouton **« Surveillances »** du menu de gauche (ou la palette de commandes `Ctrl+Maj+P`) ouvre la liste : réglage, résultat de la dernière exécution, **Exécuter maintenant**, **Mettre en pause** / **Reprendre** (la reprise repart d'une nouvelle référence), **Supprimer**. 20 surveillances au plus. Une pastille sur le bouton donne le nombre de surveillances actives.
- **Alertes** : dans l'application, un bandeau (20 secondes) et la liste « Alertes récentes » (les 50 dernières, « Effacer » pour les vider) ; quand la fenêtre n'est **pas au premier plan** (réduite, cachée, derrière une autre), une **notification du système** s'affiche aussi.
- **Arrière-plan** : par défaut les surveillances tournent **tant que Multitool est ouvert** (fenêtre réduite comprise) ; fermer la fenêtre les arrête. La case **« Continuer dans la zone de notification quand je ferme la fenêtre »** fait vivre Multitool en tâche de fond : fermer la fenêtre la cache seulement (une notification l'explique la première fois), une **icône** apparaît près de l'horloge avec un menu « Ouvrir Multitool » / « Quitter Multitool » (un clic gauche rouvre la fenêtre). Sans surveillance active, fermer la fenêtre quitte normalement ; « Quitter Multitool » arrête tout. Relancer le programme alors qu'il tourne déjà rouvre simplement la fenêtre au lieu de lancer une seconde copie (sauf en [mode portable](installation.md#mode-portable-clé-usb-sans-installation), où chaque copie est indépendante).
- **Ce qu'il faut savoir** : Multitool ne se lance pas tout seul à l'ouverture de la session (placez un raccourci dans le dossier de démarrage de Windows si vous le souhaitez) ; l'ordinateur doit être allumé et éveillé ; un outil qui demande les droits administrateur échoue dans une surveillance si Multitool n'a pas été lancé en administrateur (l'échec est signalé comme tel) ; sous Linux, l'icône demande `libayatana-appindicator3-1` (sans elle, la case est refusée avec un message et les surveillances tournent fenêtre ouverte).
- **Où sont gardées les surveillances** : dans `surveillances.json`, dans le dossier de données de Multitool (`Multitool-data` en mode portable). Il contient les réglages de l'outil tels qu'ils étaient au moment de la création (jamais de champ confidentiel) et les dernières alertes ; il se relit au lancement. Un fichier illisible est mis de côté (`.corrupt`) sans empêcher le démarrage.

### Nettoyage planifié des fichiers temporaires

Dans la même vue **« Surveillances »**, la rubrique **« Nettoyage planifié »** vide à intervalle régulier les fichiers temporaires de l'outil « Nettoyeur de fichiers temporaires », sans y penser.

- **Réglages** : la case **« Nettoyer automatiquement les fichiers temporaires »**, la **fréquence** (tous les jours, toutes les semaines, tous les mois) et **« Fichiers non modifiés depuis »** (1, 3, 7 ou 30 jours ; 3 par défaut). Seuls les fichiers ordinaires plus anciens que ce délai sont supprimés : un fichier récent n'est jamais touché.
- **Quels dossiers** : les emplacements **cochés d'office** dans le Nettoyeur (Windows : `%TEMP%`, `Windows\Temp`, miniatures, cache internet, rapports d'erreurs ; Linux : `/tmp` et miniatures ; macOS : journaux), **à l'exception** des « Éléments récents » de Windows. Les caches des navigateurs et `~/.cache` ne sont **jamais** nettoyés automatiquement (ils demandent de fermer le programme).
- **Activation** : cocher la case ouvre une **confirmation** qui rappelle que la suppression est **définitive** (pas de corbeille), liste les dossiers et ce que le nettoyage supprimerait *maintenant*. « Annuler » ne change rien. Le premier nettoyage a lieu **après un intervalle complet**, jamais tout de suite. Raccourcir le délai alors que le nettoyage est actif demande une nouvelle confirmation.
- **Voir ce qui serait nettoyé** : aperçu (nombre de fichiers et taille par dossier), rien n'est supprimé. **Nettoyer maintenant** : même nettoyage, tout de suite, après confirmation.
- **Résultat** : la rubrique affiche le prochain nettoyage et le dernier (« 12 fichiers supprimés, 340 Mo libérés »). Une alerte « Nettoyage des fichiers temporaires » est ajoutée à la liste (et un bandeau dans l'application) **seulement** quand des fichiers ont été supprimés ou que le nettoyage a échoué ; un nettoyage qui ne trouve rien reste silencieux. Les fichiers utilisés par un programme sont ignorés.
- **Quand ça tourne** : comme les surveillances, **tant que Multitool est ouvert** ; pour que ça continue fenêtre fermée, cochez « Continuer dans la zone de notification ». Sans zone de notification, fermer la fenêtre arrête le nettoyage ; l'ordinateur doit être allumé et éveillé. Un nettoyage « manqué » (ordinateur éteint) est fait au prochain lancement, une seule fois. Les réglages sont dans `surveillances.json`, comme les surveillances.

## Mode portable

Avec un fichier `portable.txt` à côté du programme, Multitool garde tout (réglages, historique, favoris, profils, tableau de bord, mémoire de traduction, références de « Surveillance d'un dossier ») dans le dossier `Multitool-data` voisin, au lieu du profil de l'utilisateur. Un badge « portable » à côté du numéro de version le confirme ; en le survolant, on voit le chemin. Mise en place et limites : [Installation](installation.md#mode-portable-clé-usb-sans-installation).

## Favoris et profils de réglages

- **Favoris** : l'étoile à côté du titre d'un outil l'ajoute aux favoris ; ils sont regroupés dans « Favorites » en tête de la liste (hors recherche), l'outil restant aussi dans sa famille. Cliquer de nouveau sur l'étoile le retire. La palette de commandes (`Ctrl+Maj+P`) propose « Ajouter aux favoris » / « Retirer des favoris ».
- **Profils** : au-dessus du formulaire, « Enregistrer… » garde les valeurs actuelles sous un nom (40 caractères, 30 profils par outil au plus ; un nom déjà pris est remplacé, la boîte le dit). Le menu « Profil » les réapplique d'un clic ; « Supprimer » demande confirmation. Les champs confidentiels (mot de passe…) ne sont **jamais** enregistrés. Un outil sans réglage n'a pas de barre de profils.
- Tout est gardé dans le stockage local de l'application (rien n'est envoyé) ; effacer les données du site les supprime.

## Ligne de commande (`multitool-cli`)

Pour les scripts et les tâches planifiées, tous les outils (sauf les outils « en direct » comme la capture de paquets ou le ping continu, qui restent dans l'application) se lancent sans interface avec le petit exécutable `multitool-cli`, joint à chaque version à côté des installateurs
(`multitool-cli-windows.exe`, `multitool-cli-linux`, `multitool-cli-macos`) ; depuis le code : `cargo run -p multitool-cli -- …`.

```text
multitool-cli list [--json]                       liste des outils (identifiant, famille, nom)
multitool-cli info subnet_calc                    champs de l'outil et valeurs par défaut
multitool-cli run subnet_calc --network 10.0.0.7/24
multitool-cli run ntp_test --format json --quiet  sortie JSON, sans l'avancement
multitool-cli run folder_compare --left A --right B --format csv > ecarts.csv
echo "motdepasse" | multitool-cli run pwned_password --password -
```

`--lang fr|en` (à placer **avant** la commande, ou variable d'environnement `MULTITOOL_LANG`) choisit la langue de l'aide, des messages et des résultats : `multitool-cli --lang en run subnet_calc`. Les clés du JSON (`resultat`, `tableau`…) ne changent jamais.

Les champs portent l'identifiant que montre `info` (`--champ valeur` ou `--champ=valeur`) ; une case à cocher s'écrit `--champ` ou `--champ=false` ; les champs omis prennent leur valeur par défaut.
Les outils qui montrent d'abord un aperçu à cocher puis proposent une action sur les lignes cochées (renommage en masse, rangement de dossier, effaceur sécurisé, archives zip, métadonnées des fichiers, images en lot…) n'affichent en ligne de commande que l'aperçu : l'action elle-même se lance dans l'application, après la case à cocher et la confirmation.
`--format text|json|csv|svg` (texte aligné par défaut ; `svg` pour les outils qui produisent une image, comme le QR code, dont le texte dessine aussi le code avec des demi-blocs Unicode à lire sur fond sombre) ; l'avancement s'affiche sur la sortie d'erreur sauf avec `--quiet`. Un champ secret (mot de passe) se donne par `--champ -` pour le lire sur l'entrée standard
plutôt que sur la ligne de commande (qui reste dans l'historique du terminal). **Codes de sortie** : 0 réussite, 1 l'outil a échoué (ou demande des droits d'administrateur), 2 erreur d'utilisation.

## Exporter un résultat (PDF, CSV, JSON)

Le bouton « Exporter », à côté de « Copier le résultat », ouvre un menu : « Exporter en PDF », « Exporter en CSV » et « Exporter en JSON » fonctionnent pour tous les utilitaires.

- **CSV** : séparateur « ; » et BOM UTF-8 (s'ouvre directement dans Excel en français). Un résultat à plusieurs parties (récapitulatif, tableau) donne plusieurs
  blocs séparés par une ligne vide. Les cellules qui commenceraient par `=`, `+`, `-` ou `@` reçoivent une apostrophe pour qu'un tableur ne les exécute pas comme une formule.
- **JSON** : outil, date, version de Multitool et résultat ; chaque ligne d'un tableau est un objet « colonne : valeur », prêt pour un script.
- **Fichier propre à l'outil** : quelques outils ajoutent une ligne à ce menu pour enregistrer un fichier dans un format d'échange (« Exporter en XML Nmap » pour le scanner de ports). Elle n'apparaît que pour ces outils, et ne sert que dans l'application.
- **Image (SVG)** : les outils qui produisent une image (« Générateur de QR codes ») ajoutent au menu « Enregistrer l'image (SVG) » ; l'image est vectorielle, donc nette à toute taille. Le PDF d'un tel résultat passe par la fenêtre d'impression (le PDF direct ne dessine pas les images).

## Exporter un résultat en PDF

Le choix **Exporter en PDF** du menu « Exporter » fonctionne pour tous les utilitaires. Il produit un rapport A4 :
titre (nom de l'utilitaire), date et heure, puis le résultat (récapitulatif, tableau à colonnes, texte).

**Voie directe (cas normal)** : une boîte « Enregistrer sous » du système s'ouvre (nom proposé : `Multitool - <outil> - <date et heure>.pdf`,
`.pdf` ajouté si besoin), puis le PDF est écrit directement par l'application (crate `crates/export`, moteur `genpdf`,
police libre DejaVu Sans intégrée : le PDF s'affiche à l'identique partout). Annuler la boîte n'écrit rien.
Elle couvre le latin (avec tous les accents), le grec, le cyrillique, l'arménien, le géorgien…

**Voie de secours (impression)** : si le résultat contient des écritures que ce moteur ne sait pas dessiner correctement — arabe, hébreu,
langues indiennes, thaï, khmer, birman (lettres à assembler ou sens de droite à gauche), chinois, japonais, coréen — le bouton ouvre à la place la fenêtre
d'impression du système : choisir **« Enregistrer au format PDF »** (ou « Microsoft Print to PDF » sous Windows). Le rendu est alors celui de la
fenêtre, noir sur blanc, avec les réglages utilisés (ex. le réseau scanné), l'en-tête du tableau répété à chaque page et sans ligne coupée.
C'est surtout utile pour le Traducteur. Un PDF direct n'est jamais produit avec des caractères remplacés par « ? » sans que l'on en soit prévenu :
dans ce cas on passe par la voie d'impression.

- Le texte à traiter (zone de texte) et l'adresse e-mail ne sont pas repris dans les réglages du rapport imprimé.
- Pour un utilitaire futur : rien à faire, le bouton s'applique à tout résultat affiché. La mise en page d'impression est à la fin de `ui/css/style.css`.
- **Limites connues** : (1) dans le PDF direct, l'en-tête d'un long tableau n'est pas répété sur les pages suivantes (le moteur ne le permet pas) ;
  (2) la boîte « Enregistrer sous » et la fenêtre d'impression du système n'ont pas pu être pilotées sur le poste de développement : elles sont simulées dans les
  tests, tout le reste (choix de la voie, écriture du fichier, contenu du PDF relu avec `pdftotext`, rendu de pages réelles de 1 à 3 pages) est vérifié.
