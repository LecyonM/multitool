# Journal des modifications

Une entrée par tâche ou modification, la plus récente en premier.

## 2026-12-25 (v0.71.0)

- **Nettoyage planifié des fichiers temporaires** (fin de l'idée A13). La vue « Surveillances » a une rubrique **« Nettoyage planifié »** : case d'activation (désactivée par défaut), **fréquence** (tous les jours, toutes les semaines, tous les mois) et **ancienneté** (« Fichiers non modifiés depuis » 1, 3, 7 ou 30 jours ; 3 par défaut), état (prochain nettoyage, dernier résultat), **« Voir ce qui serait nettoyé »** (aperçu par dossier, rien n'est supprimé) et **« Nettoyer maintenant »**.
  - **Sûreté** : seuls les emplacements **cochés d'office** de l'outil « Nettoyeur de fichiers temporaires » sont concernés, **sans** « Éléments récents » (Windows) ni caches des navigateurs ni `~/.cache` ; seuls des fichiers ordinaires plus anciens que le délai ; la liste des dossiers vient de l'outil, jamais du client. L'activation demande une **confirmation** (suppression définitive, sans corbeille, liste des dossiers, ce qui serait supprimé maintenant) et le premier nettoyage a lieu **après un intervalle complet**, jamais tout de suite. Raccourcir le délai pendant que c'est actif redemande confirmation.
  - **Résultat** : message du dernier nettoyage conservé ; une alerte (bandeau + « Alertes récentes ») seulement si des fichiers ont été supprimés ou si le nettoyage a échoué. Un seul nettoyage à la fois (planifié ou manuel).
  - **Quand** : sur la tâche de fond des surveillances : tant que Multitool est ouvert, ou fenêtre fermée avec l'option « zone de notification » (le nettoyage planifié compte comme une activité : la fenêtre se cache au lieu de se fermer, le menu de l'icône indique « Nettoyage planifié actif »). Un nettoyage manqué est fait une seule fois au lancement suivant.
  - Code : `watch.rs` (`Cleanup`, `set_cleanup`, `cleanup_due`, `record_cleanup`, `add_alert`, `busy`), `monitor.rs` (`run_cleanup`, commandes `watch_set_cleanup`, `watch_cleanup_preview`, `watch_cleanup_now`), `temp_cleaner.rs` (`Location.scheduled`, actions `preview_scheduled` / `clean_scheduled`), `ui/js/watch.js`.
  - `MULTITOOL_FIXTURE_TEMP` (compilations d'essai seulement) remplace les emplacements de l'outil par un dossier d'essai ; **tout essai qui ouvre la vue « Surveillances » doit le définir**.
- Vérifications : 2 tests du moteur + 1 de l'outil (le nettoyage planifié ne vide que les emplacements planifiés) ; essai de bout en bout dans la vraie fenêtre sur un dossier d'essai aux fichiers vieillis : aperçu sans suppression, activation refusée puis acceptée, rien supprimé à l'activation, « Nettoyer maintenant » (anciens supprimés, récents et intermédiaires épargnés, alerte), raccourcissement confirmé ou annulé, **nettoyage planifié réel** à l'échéance (60 « minutes » de 1 s), silence quand il n'y a rien à supprimer, désactivation (plus rien ne tourne), réglages relus après relance ; captures vérifiées en thème sombre, clair et contrasté. **Non vérifié** : Windows et macOS (emplacements propres à chaque système, droits administrateur pour `Windows\Temp`).
- Incident d'essai corrigé : le script d'essai des surveillances cliquait le premier bouton « danger » de la vue ; la nouvelle rubrique ajoutant « Nettoyer maintenant » avant la liste, il a lancé le **vrai** nettoyage sur le `/tmp` de la machine de test (fichiers de plus de 72 h seulement, aucun fichier de l'utilisateur concerné). Le script cible désormais `#watch-list` et définit `MULTITOOL_FIXTURE_TEMP`.

## 2026-12-25 (v0.70.0)

- **Nouvel outil : « Bande passante par application »** (idée C3, famille Réseau, juste après la capture de paquets). Il écoute une carte réseau pendant 3 à 120 secondes (15 par défaut) et dit **quel programme a envoyé et reçu combien** : octets, débit moyen, paquets, connexions et correspondant principal (avec le bouton « ↗ » vers les autres outils), une **carte proportionnelle** (surface = octets, couleur = surtout reçu ou surtout envoyé) et la **part du trafic rattachée à un programme**.
  - **Rattachement** des paquets aux programmes par la table des connexions du système, la même que « Ports en écoute » (`/proc`, `netstat -ano` + `tasklist`, `lsof`) : connexion établie reconnue par ses deux extrémités (deux connexions du même programme vers un même serveur restent distinctes), port en écoute ou socket UDP par son port local. Table relue toutes les 2 secondes **et dès qu'une connexion inconnue apparaît**, relevés cumulés, dernier relevé à la fin qui rattache après coup les octets déjà comptés « non attribués » (une connexion brève n'est plus perdue).
  - Capture **sans mode espion** (seul le trafic de cette machine, filtre `tcp or udp`) ; les échanges entre deux programmes de la machine (boucle locale) sont laissés de côté, ou comptés si la case est cochée. Octets de la couche IP. Programmes à plusieurs processus regroupés par nom. Paquets perdus par le système signalés. Barre de progression pendant la mesure.
  - Même moteur et mêmes droits que la capture de paquets (libpcap / Npcap, administrateur ou `setcap`), message explicite sinon. Code : dossier `bandwidth_by_app/` (`mod.rs`, `attribution.rs`) ; `packet_capture::flow::datagram` (lecture légère d'un paquet IPv4 / IPv6 : adresses, protocole, ports, longueur IP) et `listening_ports::read_sockets` rendus accessibles aux autres modules.
  - Aide « ? » et capture réelle fournies ; README (nombre d'outils corrigé : 53) et `docs/` mis à jour.
- Vérifications : 15 tests (attribution, boucle locale, rattachement tardif, lecture de la table pendant la mesure, erreurs, unités) ; **vraies captures** avec `libpcap` : sur `lo` avec un client et un serveur Python de noms distincts (octets et paquets identiques des deux côtés, 100 % rattaché) et sur `eth0` avec cinq téléchargements `curl` de 2,4 Mo (11,8 Mo reçus, 5 connexions attribuées à `curl`) ; essai dans la vraie fenêtre (interface, durée, case, progression, tableau, carte, durée hors bornes refusée). **Non vérifié** : Windows (Npcap, `netstat`), macOS (`lsof`), Wi-Fi, très hauts débits (le tampon du système peut déborder : signalé dans le résultat).

## 2026-12-25 (v0.69.0)

- **Surveillances en arrière-plan** (idée B2). Multitool relance un outil à intervalle régulier et **prévient quand quelque chose change** : nouvel appareil sur le réseau, port qui s'ouvre, programme installé, certificat qui approche de sa fin, serveur qui ne répond plus.
  - **Bouton « Surveiller… »** à côté de « Lancer » sur les 23 outils en lecture seule (nouvel indicateur `UtilityInfo.watchable`, `.watchable()`). Boîte : intervalle (1 minute à 7 jours) et règle : *une ligne apparaît ou disparaît* (la première colonne identifie la ligne ; quand elle se répète, c'est la ligne entière), *un chiffre de la synthèse change*, *l'outil échoue ou se rétablit* (un seul message à la panne, un seul au retour), *un mot apparaît ou disparaît*. La première exécution sert de référence. Les valeurs qui bougent sans cesse (latence, compteurs) ne déclenchent rien.
  - **Vue « Surveillances »** (menu de gauche, palette de commandes, pastille du nombre de surveillances actives) : réglage, dernier résultat, « Exécuter maintenant », pause / reprise (la reprise repart d'une nouvelle référence), suppression avec confirmation, 20 surveillances au plus ; « Alertes récentes » (50 dernières).
  - **Alertes** : bandeau dans l'application ; **notification du système** quand la fenêtre n'est pas au premier plan.
  - **Arrière-plan** : case « Continuer dans la zone de notification quand je ferme la fenêtre » : la fenêtre se cache au lieu de se fermer (tant qu'une surveillance est active), icône avec menu « Ouvrir » / « Quitter » ; une notification l'explique la première fois. Si l'icône est impossible (Linux sans `libayatana-appindicator3`, vérifié avant sa création car son absence ferait paniquer le programme), la case est refusée avec un message.
  - **Une seule instance** (`tauri-plugin-single-instance`) : relancer le programme qui tourne dans la zone de notification rouvre sa fenêtre au lieu de lancer une copie qui referait les mêmes surveillances. Pas en mode portable. La relance en administrateur passe `--relaunched` : la nouvelle instance attend la fermeture de l'ancienne avant de prendre le verrou.
  - **Fichier** `surveillances.json` dans le dossier de données (`Multitool-data` en mode portable), écrit de façon atomique ; un fichier illisible est mis de côté (`.corrupt`). Jamais de champ confidentiel : le client SNMP n'est pas surveillable.
  - Code : `crates/core/src/watch.rs` (moteur sans interface ni horloge), `src-tauri/src/monitor.rs` (tâche de fond, notifications, icône, commandes `watch_*`), `ui/js/watch.js`, boutons dans `app.js` / `index.html`.
  - Une ligne d'un tableau dont la première colonne se répète (« TCP » sur chaque ligne des ports en écoute) est maintenant nommée par la ligne entière dans l'alerte (« TCP · 0.0.0.0 · 8080 · … ») au lieu de « TCP #3 ».
- Vérifications : 16 tests du moteur, test de cohérence des outils surveillables (aucun outil en direct, écrivant ou à champ confidentiel) ; essai de bout en bout **dans la vraie fenêtre** : bouton absent sur un outil non surveillable, ajout depuis « Ports en écoute », référence, alerte quand un port s'ouvre puis quand il se ferme, pause (rien ne tourne) puis reprise, échec d'un outil signalé comme tel, surveillances conservées après relance, suppression, case « arrière-plan » ; seconde instance sous D-Bus : se termine tout de suite, la première reste ouverte. **Non vérifié** : icône de la zone de notification, notifications et instance unique sous Windows et macOS.

## 2026-12-25 (v0.68.0)

- **Historique durable chiffré, en option** (idée B7). Les 5 derniers résultats de chaque outil étaient déjà gardés d'un lancement à l'autre, en clair. Le menu **« Apparence et historique »** (le bouton en haut à droite) a une rubrique **« Historique des résultats »** avec trois choix :
  - **Conservé** (comme avant, par défaut) ;
  - **Conservé et chiffré** : AES-GCM 256 bits, clé dérivée d'un **mot de passe** (8 caractères au moins) par PBKDF2-SHA-256 (600 000 itérations, sel aléatoire) ; chaque résultat est lié à son outil et un résultat altéré est ignoré sans gêner les autres. Les résultats déjà conservés sont chiffrés au passage. Le mot de passe est demandé au lancement ; il n'est enregistré nulle part (seule une vérification chiffrée l'est) ;
  - **Non conservé** : rien n'est écrit sur le disque (les résultats déjà conservés sont effacés, après confirmation).
  - Boîte de saisie du mot de passe au lancement : « Déverrouiller », « Continuer sans l'historique » (rien n'est lu ni écrit, les données chiffrées restent intactes ; bouton « Déverrouiller… » du menu pour le faire plus tard) et « Mot de passe oublié… » (efface les résultats chiffrés, après confirmation, et repart de zéro en clair).
  - « Changer le mot de passe… » (rechiffre les résultats), « Effacer l'historique conservé… », retour au mode en clair avec confirmation. Messages d'erreur clairs (mot de passe incorrect, trop court, deux saisies différentes) ; le menu défile quand la fenêtre est basse.
  - Code : `ui/js/history.js` réécrit autour d'un cache en mémoire (l'interface garde ses appels synchrones `load` / `save`), WebCrypto sans bibliothèque ; `app.js` (boîtes, branchements, rechargement des outils déjà ouverts après un déverrouillage tardif) ; réglages stockés hors du préfixe des outils.
  - **Limites dites dans la documentation** : le chiffrement protège les résultats *au repos* (disque, copie de profil), pas contre un programme qui lirait la mémoire de Multitool en fonctionnement ; mot de passe oublié = résultats perdus.
- **Nouveau : essais de l'interface avec Node** (`npm run test:ui`, fichier `ui/tests/history.test.mjs`, 16 essais, exécutés aussi par la CI) : modes, chiffrement et relecture, mauvais mot de passe, texte chiffré déplacé vers un autre outil, relevé altéré, changement de mot de passe, retour en clair, impossibilité de quitter le mode chiffré sans mot de passe, effacement après oubli, quota de stockage plein, absence de WebCrypto, stockage illisible, outils nommés « mode » ou « crypto ».
- Vérifications : essai de bout en bout **dans la vraie fenêtre** (WebKitGTK sous Linux) : `crypto.subtle` est disponible (`tauri://localhost` est un contexte sécurisé), puis tout le parcours : chiffrement (mot de passe trop court, saisies différentes, puis valide), plus aucun texte lisible dans le stockage, relance et déverrouillage (mauvais puis bon mot de passe), restauration des relevés, annulation du retour en clair, changement de mot de passe (ancien refusé ensuite), « continuer sans l'historique » sans écriture, déverrouillage tardif, retour en clair, mode désactivé, effacement, mot de passe oublié. **Non vérifié** : WebView2 (Windows) et WKWebView (macOS).

## 2026-12-25 (v0.67.1)

- **Correctif : deux tests échouaient sous Windows** (première exécution de la CI sur le code des versions 0.60 à 0.67) :
  - **Client SNMP** : sur un port fermé, Windows signale l'ICMP « port injoignable » par « connexion réinitialisée » (code 10054) là où Linux et macOS disent « connexion refusée ». Le message d'explication (« l'équipement a répondu "port injoignable" … ») n'apparaissait donc que sous Linux et macOS ; les deux erreurs donnent maintenant la même explication. Nouveau test sur cette correspondance.
  - **Requêtes DNS** (test seulement) : le test du repli en TCP prenait le même numéro de port pour l'écoute UDP et TCP ; sous Windows ce port pouvait être interdit en TCP (plages réservées). Le test essaie maintenant d'autres ports.
- Vérifications : tests des deux modules, `cargo fmt`, clippy (0 avertissement). La confirmation sous Windows viendra de la CI.

## 2026-12-25 (v0.67.0)

- **Mode portable** (idée B8) : un fichier `portable.txt` à côté du programme, et Multitool garde **toutes ses données dans le dossier `Multitool-data`** voisin au lieu du profil de l'utilisateur : réglages et apparence, historique des résultats, favoris, profils, tableau de bord (le stockage local de la fenêtre), mémoire de traduction. Le dossier se copie d'une clé USB à une autre ; rien n'est laissé sur la machine d'un tiers.
  - **Activation** : `portable.txt` à côté de l'exécutable ; sous Linux en AppImage, à côté du fichier `.AppImage` (l'exécutable est alors monté ailleurs). Si `Multitool-data` ne peut pas être créé (clé protégée en écriture), l'application démarre en mode habituel au lieu d'échouer.
  - **Badge « portable »** à côté du numéro de version, avec le chemin des données en infobulle.
  - **Mises à jour** : sous Windows, en mode portable, le bouton devient « Télécharger la mise à jour » (l'installateur aurait mis une seconde copie ailleurs) ; sous Linux l'AppImage est remplacée en place et garde son `portable.txt`.
  - **Archive Windows** : le workflow de compilation joint `Multitool_<version>_x64-portable.zip` (`Multitool.exe` + `portable.txt`) aux fichiers produits et aux versions GitHub.
  - Code : `src-tauri/src/portable.rs` (détection, dossier, variable `MULTITOOL_DATA_DIR`) ; la fenêtre principale est désormais créée dans `setup` (`"create": false` dans `tauri.conf.json`, mêmes réglages repris de la configuration) pour recevoir son propre dossier de données ; `translator/memory.rs` lit `MULTITOOL_DATA_DIR` (après `MULTITOOL_TM_DIR`, réservée aux essais) ; commande `portable_data_dir` ; `update.rs` refuse l'installateur Windows en mode portable.
  - Volontairement hors du dossier portable : les sauvegardes du registre du désinstalleur (elles concernent la machine) et les fichiers que l'on enregistre soi-même (exports, rapports, téléchargements).
- Vérifications : 4 nouveaux tests (détection du fichier, dossier du même nom refusé, dossier du programme absent, ordre des dossiers de données sans toucher à l'environnement) ; essai de bout en bout dans la vraie fenêtre : le badge s'affiche, le stockage local et la mémoire de traduction atterrissent dans `Multitool-data` alors que le profil habituel reste intact, les données survivent à un second lancement, ne fuient pas vers le mode habituel (sans `portable.txt`), et un dossier de données impossible ramène proprement au mode habituel. **Non vérifié** : Windows et macOS (le comportement du dossier de données du WebView2 n'a pas pu être essayé), l'étape du workflow qui fabrique le `.zip` (à surveiller à la prochaine compilation Windows).

## 2026-12-25 (v0.66.0)

- **Nouvel outil : Découverte d'appareils (mDNS / UPnP)** (`service_discovery`, famille Réseau, seconde moitié de l'idée C7 validée). Liste ce qui s'annonce sur le réseau local : imprimantes, TV, enceintes, box, NAS, ordinateurs, objets connectés.
  - **mDNS / DNS-SD** (Bonjour, Avahi) : l'outil demande les types de service du réseau, puis les appareils de chaque type, puis leur port, leur texte et leur adresse quand la première réponse ne les contenait pas. Une soixantaine de types ont un nom français (« Imprimante (IPP) », « AirPlay », « Chromecast / Google Cast », « Partage de fichiers Windows (SMB) », « HomeKit »…). Modèle, fabricant, version et page d'administration sont tirés du texte annoncé.
  - **UPnP / SSDP** : appel `M-SEARCH`, réponses réunies par appareil, puis lecture de la fiche XML (nom, fabricant, modèle, type). La fiche n'est lue que si elle est en `http://`, sur la machine qui a répondu et à une adresse locale : un paquet reçu ne peut pas faire contacter un autre hôte.
  - Envoi sur **chaque carte réseau** (une prise par adresse IPv4), écoute de 1 à 15 secondes (4 par défaut) qui s'arrête d'elle-même quand plus rien n'arrive, un seul protocole au choix si l'on veut. Un tableau trié par adresse (adresse, nom, type, détails, port, protocole) et un résumé ; sans résultat, le texte explique les causes probables (autre réseau, VLAN, VPN, isolation du Wi-Fi, pare-feu, appareils en veille).
  - Aucune connexion n'est ouverte vers les services trouvés (dit dans l'outil et dans l'aide). Les boutons « ↗ » à côté des adresses proposent le scan de ports, le ping, etc.
  - Code : `service_discovery/dns.rs` (messages mDNS lus et écrits à la main : pointeurs de compression, sections de compléments, noms dont une étiquette contient un point), `mdns.rs`, `ssdp.rs`, `net.rs` (prises par carte, boucle d'écoute), `names.rs` (libellés), `mod.rs` (tableau et résumé).
  - Aide « ? » avec capture réelle (réalisée avec de faux appareils sur cette machine).
- Vérifications : 29 tests du nouvel outil (messages mDNS avec compression, paquets tronqués ou altérés octet par octet, boucle de pointeurs, déroulement complet contre de faux appareils en Rust, règles de sécurité sur l'adresse des fiches, XML malformé, rapport trié) ; essai dans la vraie fenêtre contre **de faux appareils écrits à part en Python** (autre code, paquets compressés différemment) : imprimante, Apple TV, Chromecast, NAS, lampe HomeKit, box, télévision, serveur multimédia ; une vraie écoute sur la carte réseau du bac à sable ne trouve rien, sans erreur. **Non vérifié** : de vrais appareils ; Windows et macOS.
- L'idée C7 (client SNMP + découverte mDNS / UPnP) est terminée.

## 2026-12-25 (v0.65.0)

- **Carte beaucoup plus détaillée** (géolocalisation d'une adresse IP et traceroute) : en zoomant, on voit maintenant les villes.
  - **Villes** : 7 342 villes du monde (Natural Earth), avec leur **nom en français** (Londres, Moscou, Le Caire, Pékin…), les capitales en gras. Plus on s'approche, plus il y en a ; les noms ne se recouvrent jamais, gardent la même taille à l'écran et se placent à gauche du point s'il n'y a pas de place à droite. L'épingle et les points numérotés du trajet ne sont jamais cachés par un nom.
  - **Noms de pays** en italique sur la vue d'ensemble et jusqu'à un zoom moyen.
  - **Relief au 1:10 m** (au lieu du 1:50 m) sous 60° de large : côtes, lacs, frontières ; **limites des régions** (départements/régions, États, provinces) en pointillés sous 32°. Ces données (4,5 Mo) sont découpées en tuiles de 10° et **chargées seulement au premier zoom rapproché** : l'ouverture de la carte n'est pas ralentie, et seules les tuiles visibles sont dessinées.
  - **Zoom maximal ×600** (0,6° de large, environ 60 km) au lieu de ×240 ; « Zoom sur l'épingle » cadre 10° (une région) au lieu de 24°.
  - Fonctionne hors ligne (données embarquées), suit le thème clair, sombre et le contraste élevé (frontières et régions en pleine opacité).
  - Fluidité : le fond se redessine à l'image suivante pendant un glissement ; environ 60 images par seconde mesurées dans un navigateur de test.
  - Nouveau script `scripts/build-geomap-data.py` pour régénérer les données (voir `docs/developpement.md`).
- Aides « ? » de la géolocalisation et du traceroute : textes et captures refaits.
- Vérifications : essais dans un navigateur (proportions de la carte conservées à trois largeurs de fenêtre, relief détaillé absent tant qu'on ne zoome pas, zoom maximal à la molette, aucune erreur de console, thèmes clair, sombre et contraste élevé) puis dans la vraie fenêtre de l'application (chargement du relief malgré la politique de sécurité, bascule monde ↔ détail, retour à la vue d'ensemble).
- Non vérifié : l'aspect sur Windows et macOS (autres moteurs web) ; le poids de l'application augmente d'environ 4,7 Mo.

## 2026-12-25 (v0.64.0)

- **Nouvel outil : Client SNMP** (`snmp_client`, famille Réseau, première moitié de l'idée C7 validée). Interroge un équipement du réseau **en lecture seule** (SNMP v1 et v2c ; la v3 n'est pas prise en charge).
  - **Fiche de l'équipement** : nom, description, fabricant (d'après `sysObjectID`), rôle probable, emplacement, contact, durée de fonctionnement, matériel, numéro de série ; pour une **imprimante**, pages imprimées et **niveau de chaque cartouche** (VIDE, presque vide, pourcentage).
  - **Interfaces réseau** : nom, alias, type, vitesse, état (actif, inactif, désactivée), octets reçus et émis, erreurs, avec un résumé.
  - **Parcourir une branche** (`snmpwalk`) et **lire des objets précis** (`snmpget`) : OID numériques ou noms (`system`, `ifTable`, `sysName.0`…), valeurs lisibles.
  - La communauté est un champ masqué, jamais enregistré dans l'historique ni les profils (vérifié dans la vraie fenêtre). Aucun `SET`, aucune devinette de communauté. Messages d'erreur qui listent les causes d'un silence (SNMP désactivé, pare-feu, version, communauté).
  - Code : `snmp_client/ber.rs` (encodage BER écrit à la main, lu avec contrôle des tailles : un paquet altéré donne une erreur, jamais un panic), `session.rs` (UDP, nouvelles tentatives, `walk`, réponses parasites ignorées, `tooBig`), `mib.rs` (noms et lecture des valeurs), `mod.rs` (les quatre modes).
  - Le bouton « ↗ » à côté d'une adresse IP ou d'un nom propose aussi le client SNMP.
  - Aide « ? » avec capture réelle.
- Vérifications : 31 tests du client (message BER de référence, aller-retour de tous les types, paquets tronqués et octets altérés, faux agent v1 et v2c, limites, nouvelles tentatives, saisies refusées) ; essai dans la vraie fenêtre contre un **agent SNMP écrit à part en Python** (autre code que celui de l'outil : imprimante et commutateur, v1 et v2c, mauvaise communauté). **Non vérifié** : un vrai équipement (pas de réseau local ni de `snmpd` ici).
- Reste de l'idée C7 : la découverte mDNS / UPnP.

## 2026-12-25 (v0.63.0)

- **Nouvel outil : Testeur de messagerie** (`mail_tester`, famille Réseau, idée C6 validée). Contrôle la messagerie d'un domaine **sans envoyer le moindre message** et note le résultat.
  - **Côté domaine** : serveurs MX, SPF, DMARC, DKIM (si le sélecteur est donné), **MTA-STS** (enregistrement et politique téléchargée, avec vérification que les MX du domaine y figurent) et TLS-RPT, en réutilisant les jugements de « Requêtes DNS détaillées ».
  - **Côté serveur** (quatre MX au plus, en parallèle ; ou un serveur précis `hote[:port]`) : connexion, bannière (version de logiciel révélée), `EHLO`, **STARTTLS** ou TLS direct (ports 25, 587, 465), version de TLS, **certificat** (confiance, nom, émetteur) et son échéance, authentification annoncée avant le chiffrement, taille maximale, extensions, **DNS inverse** avec contrôle « aller-retour ». Un certificat non vérifié est « À améliorer » sur le port 25 et « Problème » sur 587 et 465.
  - Chaque ligne a un verdict (Bon, À améliorer, Problème, Info) et un détail en français ; un **score** global résume. Une connexion impossible est un constat, et le port 25 bloqué en sortie est expliqué. Le dialogue s'arrête avant `MAIL FROM` : ni relais ouvert ni boîtes ne sont testés (dit dans l'outil et dans l'aide).
  - Code : `mail_tester/smtp.rs` (client SMTP écrit à la main, faux serveur d'essai), `judge.rs` (règles sans réseau), `mod.rs` (assemblage). `tls_cert` expose maintenant `builtin_roots`, `recording_config` et `found_after_handshake` pour que l'on réutilise son vérificateur après un STARTTLS ; `dns_lookup` expose `values`, `default_server` et `parse_dns_server`. Le comportement de ces deux outils ne change pas.
  - Le bouton « ↗ » à côté d'un nom de domaine propose aussi le testeur de messagerie.
  - Petite correction de texte dans « Requêtes DNS détaillées » (« pas de secours s'il tombe »).
  - Aide « ? » avec capture réelle (faux DNS, faux serveur SMTP sur le port 25 et politique MTA-STS locale).
- Vérifications : 34 tests du testeur (dialogue avec et sans STARTTLS, TLS direct, serveur muet, port fermé, AUTH, certificats expirés et non vérifiés, politique MTA-STS valide, absente ou en erreur, domaine sans messagerie, saisies refusées) ; essai dans la vraie fenêtre (domaine complet, mauvais port, serveur précis, saisies invalides). **Non vérifié** : un vrai serveur de messagerie public (pas d'accès réseau externe ici).

## 2026-12-25 (v0.62.1)

- **Carte du traceroute verrouillée sur la Terre entière** (`ui/js/geomap.js`, `ui/css/style.css`, partagée avec la géolocalisation d'IP).
  - La carte s'ouvrait déjà **zoomée sur le trajet** (« Zoom ×3,1 ») : on ne voyait qu'un bout du monde. Elle s'ouvre maintenant sur la **Terre entière** (« Monde entier », bouton « − » inactif) ; « Zoom sur le trajet » reste disponible pour cadrer les étapes à la demande.
  - **Plus rien au-delà des bords du monde** : le cadre avait une hauteur plafonnée à 420 px mais une largeur libre, donc sur une fenêtre large sa forme ne correspondait plus à celle de la carte (3,2 pour 1 au lieu de 2,5 pour 1) et on voyait de la mer vide de chaque côté, au-delà de 180° de longitude, même en glissant ou en zoomant. Le cadre garde maintenant exactement les proportions de la Terre représentée (360° × 143°) ; c'est la largeur qui est plafonnée (1 100 px), pas la hauteur.
  - Essais : navigateur de test (1 400, 700 et 420 px de large) puis **vraie fenêtre de l'application** (thèmes clair et sombre, fenêtre large puis étroite) : forme du cadre = forme de la vue à 0,01 près, vue toujours à l'intérieur de la Terre après trois zooms, des glissés répétés dans les quatre directions, « Monde entier » et « Zoom sur le trajet » ; un vrai traceroute (faux `traceroute` et faux service de localisation) ouvre bien sur « Monde entier ». Capture d'aide du Traceroute refaite (elle montre aussi le sélecteur de profil, absent de l'ancienne).

## 2026-12-25 (v0.62.0)

- **D3 : sept grandes fonctions découpées** (aucune nouvelle fonction pour l'utilisateur, sauf une correction signalée plus bas). Le but : des fonctions qui tiennent sur un écran, une étape par fonction, pour relire et corriger sans tout reprendre. Les plus longues passent de 115 à 229 lignes à des morceaux de 10 à 60 lignes.
  - **Scanner de ports** (`network_tools/port_scan.rs`, `run_with_progress` 145 lignes) : `Request::from_input` (vérification de la saisie : machine, réseau privé, ports, délai), `scan` (balayage parallèle et avancement), `findings` (tableau des ports ouverts et risques), `notes` (remarques sous le tableau).
  - **Audit de sécurité, secrets** (`security_audit/secrets.rs`, `checks` 119 lignes) : un contrôle par fonction (`ssh_key_findings`, `authorized_keys_finding`, `credential_files_finding`, `named_secret_files_finding`, `history_finding`) ; les constats sortent dans le même ordre qu'avant.
  - **Traducteur** (`translator/mod.rs`, 126 lignes) : `given_source` (un seul des trois champs, longueur du texte), `languages_of`, `email_of`, `load_source` (fichier ou dossier vérifié avant tout envoi), `translate_text`, et le rapport de lot déjà séparé. Les messages d'erreur et leur ordre sont inchangés.
  - **Informations machine** (`machine_info/mod.rs`, `describe_with` 117 lignes) : `system_rows`, `optional_checks` (santé des disques, mises à jour), `disks_grid`, `temperatures_text`. Sortie vérifiée en ligne de commande.
  - **Analyseur de fichiers** (`file_scanner/kinds.rs`, `detect` 178 lignes) : `by_signature` (formats reconnus aux premiers octets), `windows_executable`, `text_kind` (texte, scripts, pages web). **Lexeur des règles** (`file_scanner/rules.rs`, `lex` 229 lignes) : une structure `Lexer` avec une méthode par sorte de jeton (commentaires, expression régulière, chaîne, motif hexadécimal, nombre, nom, `$` / `#`) ; messages d'erreur et numéros de ligne inchangés.
  - **Téléchargeur de vidéos, mode direct** (`video_downloader/direct.rs`, `attempt` 115 lignes) : `announce` (message de connexion ou de reprise), `send` (requête avec `Range` / `If-Range`), `resume` (que faire de la réponse à une reprise : terminer, repartir de zéro ou traiter comme un nouveau téléchargement), `fresh` (erreurs, page web confiée à yt-dlp, nom et enregistrement du fichier).
  - Reste volontairement telle quelle : `security_audit/windows.rs::evaluate` (130 lignes), propre à Windows et impossible à essayer sur la machine de développement ; plus aucune autre fonction hors tests ne dépasse 105 lignes.
- **Correction (scanner de ports)** : quand plusieurs remarques s'appliquaient sous le tableau (ports à risque, versions à faille connue, ports sans réponse), seule la dernière s'affichait, les autres écrasaient les premières. Elles sont maintenant toutes affichées, séparées par une ligne vide. Un test couvre ce cas.
- Vérifications : les tests existants de chacun de ces outils passent sans modification (scanner 13, audit 43, traducteur 51, fichiers suspects 67, téléchargeur 65, informations machine 15), plus un test nouveau (remarques cumulées).

## 2026-12-25 (v0.61.0)

- **B4 : tableau de bord personnalisable** (`ui/js/dashboard.js`, `ui/index.html`, `ui/css/style.css`).
  - Nouveau bouton **« Personnaliser »** en haut du tableau de bord : un panneau liste les 8 tuiles (Processeur, Mémoire, Réseau, Activité, Alertes, Derniers résultats, Disques, Raccourcis) avec une case « afficher » et les boutons **Monter / Descendre** (utilisables au clavier, sans glisser-déposer ; le bouton qui n'a plus de raison d'être actif passe le focus à son voisin), « Rétablir l'affichage par défaut » et « Terminé » (Échap ferme aussi le panneau et rend le focus au bouton). Chaque action est annoncée aux lecteurs d'écran (« « Disques » : position 5 sur 8. », « « Mémoire » masquée. »).
  - **Mémorisé sur l'ordinateur** (`localStorage`, clé `multitool.dashboard.layout`) : ordre et tuiles masquées reviennent à l'ouverture suivante. Lecture à l'épreuve des fichiers abîmés ou anciens : JSON invalide, tuiles inconnues ou en double ignorées, tuiles ajoutées plus tard dans une version future placées à la fin ; si le stockage est indisponible, le choix vaut pour la session.
  - Le relevé toutes les 2 secondes ne défait pas le choix et ne vole pas le focus (le panneau est construit une seule fois, seules les tuiles sont redessinées). Sans relevé de la machine (aperçu hors application), un seul message remplace les tuiles d'état, où qu'elles soient rangées ; si tout est masqué, un message l'explique. Les tuiles rangées autrement peuvent laisser des trous : la grille les comble avec les tuiles suivantes (`grid-auto-flow: dense`), l'ordre de tabulation reste celui de la liste.
  - Le panneau suit les thèmes et le contraste élevé (essayé en sombre Terminal et en clair à contraste élevé).
- Essai dans la vraie fenêtre (`/tmp/dash_e2e.py`) : ordre d'origine, ouverture (focus sur la première case), masquer une tuile, persistance malgré le relevé de 2 s, Monter par clavier, boutons inactifs aux bords, annonces, tuile placée en tête, enregistrement, rechargement de la page, Échap, tout masquer, rétablir, quatre contenus de stockage invalides (dont des tuiles inconnues et en double), contraste élevé. Pas de test Rust (changement d'interface seul).

## 2026-12-25 (v0.60.0)

- **A13 (2/3) : images semblables**, nouveau mode du « Détecteur de doublons » (nouveau fichier `disk_tools/image_hash.rs`).
  - Nouveau champ « Que chercher ? » : « Fichiers identiques, octet pour octet » (comportement inchangé, par défaut) ou « Images semblables : même photo redimensionnée ou recompressée », et un champ « Sensibilité » (stricte, normale par défaut, large).
  - **Empreinte visuelle (dHash)** : l'image est réduite à une grille de 17 × 17 zones de gris ; on note pour chaque zone si elle est plus claire ou plus sombre que sa voisine de droite et que sa voisine du dessous (1 024 repères, un écart de 2 niveaux de gris sur 255 est ignoré pour que le bruit de compression ne compte pas). Ce motif de contrastes résiste au changement de taille, à la recompression et aux réglages de luminosité. Écart maximal toléré : **stricte** 61 repères (environ 6 %), **normale** 122 (12 %), **large** 204 (20 %) ; sur les images d'essai, redimensionnement, vignette, JPEG de qualité 30 à 90 et luminosité restent sous 61, contraste et recadrage de 3 % sous 122, et des images différentes sont à plus de 300. Formats : JPEG, PNG, GIF (première image), BMP, WebP, reconnus **au contenu** (une extension trompeuse ne compte pas). Les JPEG sont décodés directement à taille réduite (1/2, 1/4 ou 1/8, bibliothèque `jpeg-decoder`) : 60 photos de 6 mégapixels en 2 secondes dans une version de développement ; les autres formats passent par `image` (sans son décodeur JPEG).
  - **Groupes** : rangés autour de la plus grande image encore libre (une image n'est jamais dans deux groupes, et une chaîne A~B~C ne rassemble pas A et C). Le tableau donne le groupe, le fichier, le dossier, les **dimensions**, la taille, la date et la **ressemblance** en pourcentage ; la première ligne de chaque groupe est la référence (la plus grande). Récapitulatif : images comparées, groupes, espace récupérable, images trop uniformes (un aplat n'a pas assez de contrastes pour être comparé) et images illisibles ou invalides, avec quelques exemples et leur raison.
  - **Suppression prudente** (nouveau bouton « Supprimer définitivement les images cochées ») : **rien n'est coché d'avance** (deux images qui se ressemblent ne sont pas la même image) ; avant chaque suppression, l'image doit être inchangée depuis l'analyse (taille et date) et une autre image du groupe doit être toujours présente et inchangée. Les moins bonnes images sont traitées d'abord : en cochant tout, c'est la plus grande qui reste. Un fichier modifié, absent ou hors des groupes trouvés est refusé et signalé.
  - Garde-fous : 20 000 images, 200 Mo par fichier, 200 millions de pixels, dimensions limitées à 40 000, calcul des empreintes arrêté au bout de 15 minutes (le résultat le dit). **Limites** : une image tournée ou retournée n'est pas reconnue, la rotation EXIF n'est pas appliquée, le JPEG en couleurs CMJN n'est pas lu.
  - Nouvelles dépendances (Rust pur) : `image` (formats PNG, GIF, BMP, WebP seulement) et `jpeg-decoder` ; `jpeg-encoder` pour les tests.
- **Aide** : l'exemple d'une liste de choix montre maintenant le libellé du choix (« Images semblables : … ») et non sa valeur interne (`similar`), pour tous les outils.
- Tests : 11 nouveaux (empreintes : copies proches, images différentes éloignées, tous les formats, JPEG sans extension, fichiers refusés avec la raison, JPEG coupé sans plantage, formes extrêmes, pourcentages ; détecteur : une photo en trois tailles forme un groupe sans case cochée, sensibilités, seuil de taille et mode inconnu, dernière image jamais supprimée et meilleure image conservée, fichiers modifiés ou étrangers refusés). Essai dans la vraie fenêtre : 9 photos de 2400 × 1600 (une en quatre versions : JPEG d'origine, JPEG web, vignette PNG, version éclaircie) regroupées, aucune case cochée, bouton de suppression inactif, confirmation, suppression de trois images sur quatre, la plus grande conservée, autres photos et fichiers intacts. Capture d'aide du Détecteur de doublons refaite.
- **Non vérifié** : de vraies photothèques d'appareil photo (les images d'essai sont fabriquées) ; on ne sait donc pas encore comment se comportent la sensibilité « large » sur des rafales de photos et les JPEG exotiques (progressifs rares, profils de couleur).

## 2026-12-25 (v0.59.0)

- **A13 (1/3) : carte des gros dossiers (treemap)**, dans « Analyseur d'espace disque » ; le tableau et les boutons existants restent en dessous.
  - **Carte en rectangles** : un rectangle par élément du dossier analysé (sous-dossier ou fichier), de **surface proportionnelle à sa taille** (disposition « squarified », rectangles aussi proches du carré que possible). Chaque sous-dossier montre son **contenu direct à l'intérieur** (les 10 plus gros éléments, le reste regroupé en « Autres (n éléments) ») ; au-delà de 30 éléments, les plus petits sont regroupés en « Autres éléments (n) ». Un dossier vide, ou qui ne contient que des fichiers vides, n'a pas de carte.
  - **Couleur = type de fichier dominant** (vidéos, images, musique, archives et images disque, documents, programmes, code et journaux, autres), fixe d'une analyse à l'autre ; la légende, le nom, la taille, la part et le type écrits dans le rectangle et dans son infobulle disent la même chose : la couleur n'est jamais seule à porter l'information. Texte et fonds vérifiés à plus de 4,5:1 dans tous les thèmes ; le contraste élevé double les contours et épaissit le liseré de couleur.
  - **Clic sur un dossier** (rectangle ou bande de son nom) : la même action que « Ouvrir le dossier coché » descend dedans ; fonctionne aussi pour les dossiers montrés à l'intérieur d'un autre. Les rectangles sont des boutons accessibles au clavier (Tab, Entrée) avec un libellé complet pour les lecteurs d'écran ; les fichiers ne sont pas cliquables. Les rectangles trop petits pour un texte restent présents (infobulle) sans étiquette.
  - Côté code : nouveau type `Treemap`/`TreemapNode` dans `multitool-core` (`Output::with_treemap`, absent des anciens résultats), calculé par l'analyseur (les nombres et les libellés viennent de Rust, l'interface ne fait que dessiner) ; dessin dans `ui/js/treemap.js` (aucune dépendance). Les exports CSV/JSON/PDF et la ligne de commande ne changent pas (la carte est un complément visuel du tableau).
- Tests : 3 nouveaux côté Rust (carte d'un dossier avec contenu à l'intérieur, couleurs et clés, regroupement au-delà de 30 éléments et de 10 enfants, dossier vide ou de fichiers vides sans carte, clic sur un rectangle de second niveau) et un essai de la disposition sous node (surface totale exacte, proportions, aucun recouvrement ni débordement, tailles très inégales). Essai dans la vraie fenêtre : carte affichée, surfaces dans l'ordre des tailles, légende, descente par un dossier puis par un sous-dossier, contrastes dans les trois thèmes, fenêtre étroite, aucune carte pour un dossier vide. Capture d'aide refaite.
- **Non vérifié** : l'affichage dans WebView2 (Windows) et WKWebView (macOS) ; seul WebKitGTK (Linux) a pu être essayé. Les couleurs utilisent `color-mix()` avec un fond de secours uni pour les moteurs plus anciens.

## 2026-12-25 (v0.58.0)

- **A17 (2/2) : file d'attente et reprise des téléchargements**, dans « Téléchargeur de vidéo » (nouveaux fichiers `partial.rs` et `queue.rs` ; `direct.rs` réécrit autour de la reprise).
  - **File d'attente** : le champ « lien » devient une zone de texte, un lien par ligne (lignes vides et `#` ignorées, doublons retirés, 50 au plus). Chaque lien est traité à son tour (« Vidéo 2 sur 5 : … » dans la barre) et **un échec n'arrête pas les suivants** ; le bilan donne les compteurs et un tableau lien par lien (état, fichier, taille, méthode, raison d'un échec). Avec un seul lien, rien ne change (mêmes messages, mêmes lignes de résultat).
  - **Reprise après une coupure** (liens directs) : le début reçu est conservé (`nom.mp4.part` et une fiche `nom.mp4.part.json` avec l'adresse, le nom prévu, la taille annoncée et un validateur). La reprise envoie `Range: bytes=N-` avec `If-Range` (`ETag` fort de préférence, sinon `Last-Modified`) : le serveur ne renvoie la suite que si le fichier n'a pas changé ; réponse 200 (fichier modifié ou plages ignorées) → on repart de zéro, jamais de deux versions collées ; réponse 416 → fichier déjà complet (terminé) ou plus court (recommencé). Sans validateur fort, le début n'est pas gardé et rien n'est réessayé.
  - **Nouvelles tentatives automatiques** : champ « Nouvelles tentatives en cas de coupure » (0 à 5, 2 par défaut), attente croissante (3 s, 6 s, 9 s…), qui reprennent là où la coupure est survenue. Quand elles sont épuisées, le début est gardé et le message l'indique ; relancer le même lien ou la même liste, même après avoir fermé l'application, reprend à cet endroit. `MULTITOOL_DOWNLOAD_RETRY_MS` remplace l'attente pour les essais.
  - **Journal des vidéos terminées** : `.multitool-downloads.json` dans le dossier de destination (lien, nom du fichier, taille ; 2 000 entrées au plus ; écrit après chaque vidéo, seulement pour une file de plusieurs liens). Relancer la même liste saute ce qui est terminé (fichier toujours présent, même taille) et ne fait que le reste. Nouveau champ « Si un téléchargement a déjà eu lieu ou a été interrompu » : « Reprendre et sauter les vidéos terminées » (par défaut) ou « Tout retélécharger » (rien n'est écrasé : `video (1).mp4`).
  - Un début conservé n'écrase jamais un fichier du même nom apparu entre-temps ; les fiches abîmées, d'une autre version ou au nom dangereux sont ignorées. yt-dlp : `--continue` / `--no-continue` selon le choix (il reprend lui-même ses fichiers partiels). Le suffixe de la progression d'une reprise ne compte que les octets reçus pendant l'essai pour la vitesse.
- **Correction** : un test du débit multi-flux (v0.55.0) comparait le débit cumulé à celui de *chaque* flux, y compris du plus rapide, ce qui est faux quand les flux ne finissent pas en même temps ; il a échoué une fois sur le runner macOS de la CI (`several_streams_download_in_parallel_and_add_up`). Il compare maintenant au plus lent des flux, comme le disait déjà son commentaire. Aucun changement de comportement du logiciel.
- Tests : 28 nouveaux pour le téléchargeur (fiches de reprise, validateurs, journal, lecture de la liste de liens, reprise dans la même exécution et à la suivante, sans reprise, fichier modifié, serveur qui ignore les plages, `ETag` faible ou absent, date de modification seule, 416 sur un début complet ou trop long, fichier apparu entre-temps, lien seul, file d'attente avec échecs, relance de la même liste, « tout retélécharger », file interrompue puis reprise, progression numérotée, limites, formulaire, drapeaux de yt-dlp, file mêlant lien direct et page avec faux yt-dlp). Essai dans la vraie fenêtre contre un faux serveur qui coupe des connexions : lien coupé repris automatiquement (200 Ko puis le reste), file de trois liens (un introuvable, un coupé deux fois : 100 Ko puis 200 Ko conservés, terminé à la troisième exécution), relance de la liste sans redemander la vidéo terminée, « tout retélécharger » sans écrasement. Capture d'aide du Téléchargeur refaite.
- **Non vérifié** : la reprise contre de vrais serveurs de vidéos et le comportement de yt-dlp lui-même (absent de l'environnement de développement).

## 2026-12-25 (v0.57.0)

- **A17 (1/2) : mémoire de traduction et traduction par lot**, dans « Traducteur » (le module devient un dossier : `memory.rs`, `session.rs`, `batch.rs` en plus de `api.rs`, `chunks.rs`, `detect.rs`, `languages.rs`).
  - **Mémoire de traduction locale** : chaque ligne traduite est gardée dans `translation_memory.json` (dossier de données de l'application, jamais envoyé nulle part) avec sa paire de langues ; une ligne déjà vue vient de la mémoire sans aucun appel au service. Écriture atomique (fichier temporaire puis renommage), enregistrement tous les 20 nouveaux ajouts et à la fin même en cas d'erreur, 20 000 phrases au plus (les plus anciennes sont oubliées), fichier abîmé ou d'une version inconnue mis de côté en `.corrupt` au lieu d'être écrasé. Nouveau champ « Mémoire de traduction locale » : utiliser et enrichir (par défaut), ne pas l'utiliser (ancien comportement, découpage en morceaux de 450 octets), ou la vider puis l'utiliser. Le récapitulatif indique phrases reprises, envoyées et taille de la mémoire. La variable `MULTITOOL_TM_DIR` déplace le dossier (essais).
  - **Reprise après la limite quotidienne** : la limite gratuite de MyMemory arrêtait tout et perdait le travail fait ; maintenant les phrases déjà traduites restent en mémoire, le message d'erreur le dit, et relancer la même traduction n'envoie plus que le reste.
  - **Traduction par lot** : nouveaux champs « fichier », « dossier » (un seul des trois, avec le texte, sinon erreur claire) et « dossier d'enregistrement ». Formats `.txt`, `.md`, `.srt`, `.vtt` ; structure conservée (indentation et fins de ligne, marqueurs Markdown, blocs de code non envoyés, numéros, horaires, `WEBVTT`/`NOTE`/`STYLE`/`REGION` et balises des sous-titres, lignes sans lettres laissées telles quelles). Les originaux ne sont jamais modifiés : sortie `nom.<langue>.<ext>`, jamais écrasée sans la case « écraser les traductions déjà enregistrées ». Les fichiers déjà nommés comme une traduction vers la langue demandée sont laissés de côté et comptés. UTF-8 avec ou sans BOM, ancien Windows-1252 reconnu et converti en UTF-8, UTF-16 et binaires refusés ; 2 Mo, 200 000 caractères et 50 fichiers au plus. Si la limite du service est atteinte en cours de lot, le fichier en cours n'est pas écrit à moitié, les suivants sont marqués « non traité » et le rapport explique comment reprendre. Tableau fichier par fichier (format, lignes, mémoire, service, état, destination).
  - Le texte saisi garde son comportement (10 000 caractères, « partie N sur M », estimation de la langue) ; avec la mémoire, il est traduit ligne par ligne.
- Tests : 26 nouveaux (mémoire : relecture après redémarrage, paires de langues, plafond, fichier abîmé, mémoire volatile, dossier de données ; lots : formats, Markdown, sous-titres SRT et VTT, ancien codage, noms de sortie, liste de dossier ; traducteur contre un faux serveur MyMemory : reprise de phrases répétées, mémoire désactivée ou vidée, reprise après limite atteinte pour un texte et pour un lot, ligne très longue, dossier de sortie, écrasement, contrôles avant tout envoi). Essai dans la vraie fenêtre contre un faux service : texte avec ligne répétée (2 appels pour 3 lignes), dossier de 3 fichiers (`.txt`, `.srt`, `.md`, code non envoyé), relance sans écraser, limite simulée en cours de lot puis reprise (seules les phrases inconnues sont envoyées), mémoire désactivée puis vidée. Capture d'aide du Traducteur refaite. Les libellés des listes du formulaire sont raccourcis pour ne plus être coupés.
- **Non vérifié** : un appel réel au service MyMemory (pas d'accès à internet depuis l'environnement de développement) ; l'emplacement de la mémoire sous Windows et macOS (seul le calcul du chemin est testé).

## 2026-12-25 (v0.56.0)

- **A14 : analyse d'un dossier entier, règles personnalisées au format YARA et empreintes connues**, dans « Vérificateur de fichiers » (nouveaux fichiers `file_scanner/folder.rs` et `file_scanner/rules.rs`).
  - **Dossier entier** : nouveau champ « …ou un dossier entier » (à remplir à la place du fichier ; les deux remplis donnent une erreur claire), case « parcourir aussi les sous-dossiers » (cochée) et plafond de fichiers (500 par défaut, 5000 au plus). Chaque fichier reçoit la même analyse qu'en mode fichier (16 premiers Mo lus, empreintes de tout le fichier jusqu'à 512 Mo), les liens et jonctions ne sont pas suivis. Le résultat compte les fichiers par verdict (très suspects, suspects, à vérifier, sans signe) et dresse un tableau classé du plus grave au moins grave : verdict, note, chemin relatif, type, taille, constat principal, SHA-256 (exportable en CSV/JSON/PDF par les boutons habituels). Fichiers illisibles, plafond atteint et parcours interrompu sont signalés. La signature numérique et la marque « téléchargé depuis Internet » restent propres au mode fichier.
  - **Règles personnalisées** (« à la YARA ») : un sous-ensemble écrit à la main, sans dépendance : `rule … { meta: strings: condition: }`, chaînes `"texte"` (`nocase`, `wide`, `ascii`, échappements `\xHH`), octets `{ 4D 5A ?? 00 }` avec jokers, expressions régulières `/…/i` `/…/s` (sur les octets, en temps linéaire), conditions `and` / `or` / `not`, parenthèses, `any|all|N of them`, `of ($a, $pre*)`, `#a > 2`, `filesize < 5MB`, `uint16(0) == 0x5A4D` (et `uint8`, `uint32`, `uint16be`, `uint32be`), commentaires `//` et `/* */`. Les mots-clés français (`règle`, `chaînes`, `gravité`, `conseil`, `et`, `ou`, `non`) sont acceptés. Gravité (`severity`) par défaut « Élevée ». 50 règles et 64 Ko au plus. Une erreur indique la ligne en cause ; sauts `[n-m]`, alternatives, `fullword`, modules et `import` ne sont pas gérés et refusés clairement.
  - **Empreintes connues** : une liste SHA-256, SHA-1 ou MD5 (une par ligne, nom facultatif, format `sha256sum` accepté, `#` pour les commentaires, 10 000 au plus) : un fichier dont l'empreinte y figure est signalé critique. C'est la version locale de la « réputation du hash » : aucune empreinte n'est envoyée, on fournit sa propre liste (bulletin de sécurité, export d'un outil). La consultation d'un service en ligne reste à faire.
  - Le fichier n'est plus lu deux fois (analyse puis empreintes) : une seule passe fait les deux. Les constats du mode fichier sont triés après l'ajout de la signature et de l'origine (la signature invalide remonte en tête).
  - Le champ « dossier » est vide par défaut (le champ standard proposait « Téléchargements », ce qui aurait rempli les deux champs en même temps ; trouvé par l'essai dans la fenêtre réelle). `disk_tools::walk` devient `pub(crate)` pour être réutilisé.
- Tests : 19 nouveaux (règles : règle YARA complète, mots-clés français, texte / `wide` / `nocase` / échappements, octets à jokers, expressions régulières, conditions et précédence, en-têtes `uintNN`, plafond de comptage, 25 erreurs de syntaxe avec leur ligne, plusieurs règles ; empreintes : formats, correspondance, ligne fautive ; dossier : parcours complet et ordre, sans sous-dossiers, plafond, liens symboliques non suivis, règles et empreintes sur chaque fichier, rapport, fichier illisible, dossiers refusés). Essai dans la vraie fenêtre : dossier de quatre fichiers (requêtes SQL, empreinte connue, règle déclenchée), règle fautive refusée avec « ligne 5 », fichier et dossier remplis ensemble refusés, mode fichier avec règle.

## 2026-12-25 (v0.55.0)

- **A4 : débit multi-flux dans « Test de latence et de débit »**. Le code de l'outil passe en dossier `latency/` (`mod.rs` pour la latence, `speed.rs` pour les débits). Deux nouveaux champs : **« Flux en parallèle pour les débits »** (1 à 8, 1 par défaut, donc rien ne change si l'on n'y touche) et la case **« Comparer avec un seul flux d'abord »**. Avec plusieurs flux, les téléchargements (jusqu'à 25 Mo chacun) et les envois (8 Mo chacun) partent ensemble depuis des fils séparés ; le débit affiché est le cumul (octets de tous les flux ÷ durée du plus long), suivi de **« Débit par flux »** et de **« Répartition entre les flux »** (équilibrés si le plus lent atteint 70 % du plus rapide, assez ou très inégaux sinon : une connexion bridée ou qui perd des paquets). Un flux en échec n'annule pas la mesure : il est compté dans « Flux en échec » avec sa raison. Avec la comparaison, une mesure d'un seul flux (8 s au plus) précède celle en parallèle et la ligne **« Gain du multi-flux »** dit ce qui limite : × 1 = la bande passante, × 1,6 ou plus = un seul flux ne remplit pas la ligne (latence élevée, fenêtre TCP, serveur qui bride chaque connexion). Le test du bufferbloat tourne pendant la mesure en parallèle.
- Les adresses des mesures sont remplaçables par `MULTITOOL_SPEED_DOWN`, `MULTITOOL_SPEED_UP` et `MULTITOOL_SPEED_PROBE` (essais de bout en bout contre un faux serveur local, comme `MULTITOOL_STUN`).
- Tests : 13 nouveaux dans `speed.rs` (téléchargement simple, flux en parallèle qui s'additionnent, flux en échec compté sans annuler les autres, tous en échec, progression, envois en parallèle, verdicts d'équilibre et de gain avec leurs seuils, rapports complets contre un faux serveur HTTP local, comparaison avec un seul flux réussie et ratée, virgule française). Essai dans la vraie fenêtre : faux serveur qui bride chaque connexion à environ 11 Mb/s, 3 flux donnent 32,5 Mb/s, répartition équilibrée et « × 3,0 », puis retour à un flux sans les lignes multi-flux.

## 2026-12-24 (v0.54.0)

- **A1 (fin) : type de NAT et MTU du chemin**, dans « Informations sur ma connexion » (devenue un dossier `connection_info/` : `mod.rs`, `nat.rs`, `mtu.rs`). Deux nouvelles cases, décochées par défaut. (1) **Type de NAT** : requêtes STUN (RFC 5389, écrites à la main : requête « Binding », lecture de `XOR-MAPPED-ADDRESS` en IPv4 et IPv6 et de l'ancien `MAPPED-ADDRESS`) envoyées depuis un même port UDP à deux serveurs publics (`stun.l.google.com`, `stun.cloudflare.com`, remplaçables par la variable `MULTITOOL_STUN` pour les essais). Verdict : aucun NAT, NAT à cône (même adresse et même port pour les deux serveurs), NAT symétrique (le port change), indéterminé ou UDP bloqué ; signale aussi le partage d'adresse de l'opérateur (CG-NAT, 100.64.0.0/10), le port conservé ou non et une adresse STUN différente de l'adresse publique du service web (VPN ou proxy probable). Les nuances cône complet / restreint / à port restreint ne sont pas testées (elles demandent un serveur STUN spécial) et le texte le dit. (2) **MTU du chemin** : `ping` du système avec interdiction de fragmenter (options Linux, macOS et Windows), taille croissante puis dichotomie, aidée par la MTU que le message d'erreur annonce quand il en donne une ; résultat en octets, taille utile TCP (MSS), explication de la valeur (PPPoE 1492, 6in4 1480, WireGuard 1420, VPN, 4G/5G…) et réglage conseillé si elle est sous 1500. Cible au choix (1.1.1.1 par défaut), contrôlée avant d'être passée à `ping`.
- **Correction** : le scanner de ports laissait 150 ms à un service pour annoncer sa bannière ; sur une machine chargée (essais en parallèle sur un exécuteur de CI) un test a manqué la bannière et échoué par hasard. L'attente vaut maintenant trois fois le temps de connexion, entre 300 ms et 1 s (ce qui aide aussi pour les serveurs lointains), avec un test sur ces bornes.
- Tests : 9 pour le NAT (requête, réponses IPv4/IPv6 avec et sans XOR, réponses étrangères ou abîmées refusées, attributs inconnus sautés, classement, CG-NAT, textes, trois routeurs simulés par de faux serveurs STUN locaux sur le vrai réseau local, serveurs muets, variable d'environnement et outil complet) et 7 pour la MTU (commandes des trois systèmes, lecture de la sortie en anglais et en français, recherche exacte pour 9 valeurs avec et sans indice, nombre d'essais, cible muette / `ping` absent / paquets minuscules, explications, vraie commande sur la boucle locale). Vérifié dans l'application réelle : MTU **réellement mesurée** à 1400 octets sur le réseau de la machine de développement (valeur confirmée par `ping -M do` à la main) et NAT symétrique reconnu face à deux faux serveurs STUN. **Non vérifié** : les vrais serveurs STUN (pas d'accès UDP à internet depuis l'environnement de développement), `ping -D` de macOS et `ping -f` de Windows (seules les commandes construites sont testées).

## 2026-12-24 (v0.53.0)

- **A10 (2/2) : ping continu, alertes, courbe de latence et SLA mensuel** (l'outil devient un dossier `ping_monitor/` : `mod.rs`, `alerts.rs`, `sla.rs`). (1) **Alertes** : passage hors ligne (3 pertes de suite) et retour toujours signalés ; seuils facultatifs « latence au-dessus de N ms (trois mesures de suite) » et « perte au-dessus de N % (20 dernières mesures, 10 au moins) », une alerte par épisode seulement (fin d'épisode annoncée aussi, pas de va-et-vient autour du seuil). Liste « Alertes » au-dessus du tableau, annonce aux lecteurs d'écran, compteur dans la ligne d'état et **notification système** quand la fenêtre est au second plan. (2) **Courbe de latence** : le détail d'une cible (clic sur sa ligne, qui se rafraîchit à chaque mesure) dessine ses 600 dernières mesures en SVG (barres rouges pour les pertes, seuil en pointillés, résumé pour les lecteurs d'écran), avec statistiques et disponibilité par mois. (3) **SLA mensuel** : mesures, réponses, disponibilité, pannes et latence moyenne par mois (UTC) et par cible, bouton « Exporter le SLA mensuel .csv » et « Synthèse » ; avec un dossier choisi, les compteurs sont repris d'une session à l'autre dans `ping_sla.json` (écriture atomique, fichier illisible refusé et jamais écrasé).
- **Noyau et interface** : `LivePoll` gagne `alerts` (avec le curseur, chaque alerte n'est remise qu'une fois) et `LiveDetail` gagne `chart` (`LiveChart`) ; l'interface en direct affiche la liste d'alertes, redessine le détail d'une ligne d'un tableau remplacé en bloc seulement s'il a changé, masque les « octets bruts » quand il n'y en a pas, et distingue deux exports de même extension par leur libellé. Les lignes du tableau du ping sont numérotées à partir de 1 (elles commençaient à 0).
- **Nouvelle dépendance** : `tauri-plugin-notification` (officiel Tauri ; 51 paquets de plus dans `Cargo.lock`, dont `zbus` pour Linux, sans bibliothèque système supplémentaire) et permission `notification:default`. À défaut de service de notifications, l'alerte reste affichée dans la fenêtre.
- Tests : 7 pour les alertes (hors ligne et retour, latence sur trois mesures et sans va-et-vient, mesure perdue, perte sur 20 mesures, cible muette, remise à zéro, journal numéroté), 8 pour le SLA (mois et cibles, panne à cheval sur deux mois, CSV, reprise entre sessions, fichier illisible ou d'une version plus récente refusé, dossier inutilisable, erreur d'écriture puis reprise) et 6 de bout en bout du moniteur avec une cible au scénario écrit (alertes remises une fois, état, détail et courbe, synthèse et export du SLA, « Vider », démarrage). Vérifié dans l'application réelle avec un faux serveur TCP qui tombe puis revient : alertes, courbe avec barres rouges, synthèse et fichier `ping_sla.json`. **Non vérifié** : l'affichage d'une vraie notification (pas de bureau dans l'environnement de développement ; seule la présence de l'API dans la fenêtre l'est) sur Windows, macOS et Linux.

## 2026-12-24 (v0.52.0)

- **A10 (1/2) : récepteur syslog, alertes, journal qui tourne et adresses citées** (l'outil devient un dossier `syslog_receiver/` : `mod.rs`, `alerts.rs`). (1) Champ « Règles d'alerte » : une règle par ligne, même syntaxe que le filtre d'affichage (jusqu'à 20) ; les messages concernés sont marqués « ⚠ », le détail nomme les règles déclenchées, la ligne d'état compte les alertes depuis le début de l'écoute, la synthèse les détaille par règle et l'export `.csv` ajoute une colonne « Alertes ». (2) Champs « Enregistrer aussi chaque message dans un dossier » et « Taille d'un fichier journal » : `syslog.log` reçoit une ligne par message (date UTC ISO, source, texte d'origine sur une seule ligne), avec rotation à la taille choisie (`syslog.1.log` à `syslog.5.log`, le plus ancien supprimé). Une écriture impossible est signalée dans la ligne d'état sans arrêter la réception. (3) La synthèse liste les adresses IP publiques citées dans les messages, les plus fréquentes d'abord, avec un renvoi vers la géolocalisation par lot. Règles et dossier sont contrôlés au démarrage.
- **Correction** : dans le tableau du récepteur, le titre de la colonne « N° » manquait, ce qui décalait tous les titres d'une colonne ; un test compare maintenant le nombre de titres à celui des cellules. Le test de réception réelle dépendait de l'ordre d'arrivée entre UDP et TCP (échec rare) : il attend maintenant le premier message avant d'ouvrir la connexion TCP.
- Tests : 3 pour `alerts.rs` (lecture des règles, rotation sur 200 lignes sans ligne coupée ni dépassement, ajout à un fichier existant et dossier inutilisable) et 6 dans le récepteur (alertes bout en bout sur de vrais datagrammes UDP et export CSV, rotation et erreurs d'écriture sans perte de messages, adresses citées, validation au démarrage, titres de colonnes). Vérifié dans l'application réelle (règle fausse refusée, ⚠ dans le tableau, détail, synthèse, fichier `syslog.log` écrit). Restent pour A10 : alertes, SLA mensuel et graphique du ping continu.

## 2026-12-24 (v0.51.0)

- **A8 (1/2) : géolocalisation par lot**, dans « Géolocalisation d'une adresse IP » (devenue un dossier `ip_geolocation/` : `mod.rs`, `batch.rs`). Nouveau champ « Plusieurs adresses, ou un journal à analyser » : les adresses IPv4 et IPv6 sont extraites d'un texte libre (liste ou lignes de journal ; port, crochets, ponctuation acceptés ; horaires, adresses MAC et numéros de version ignorés), comptées, les privées ou réservées écartées ; les 40 plus fréquentes sont localisées, quatre requêtes à la fois, et le lot s'arrête proprement si le service répond « trop de demandes » (les restantes sont marquées non interrogées). Résultat : synthèse (trouvées, ignorées, non interrogées, sans résultat, pays les plus fréquents pondérés par les occurrences) et tableau exportable en CSV (adresse, occurrences, pays, région, ville, fournisseur, AS). L'outil rappelle que les adresses sont envoyées à `ipwho.is`.
- Tests : 4 pour le lot (extraction dans un journal réel fabriqué, tri par fréquence et erreurs par adresse, limite de débit, coupe à 40) contre un faux service local, et 1 pour le champ dans l'outil. Les autres volets de A8 (plusieurs sources comparées, détection VPN/proxy/Tor, réputation) reposent sur des services externes non joignables depuis l'environnement de développement ; ils restent à faire.

## 2026-12-24 (v0.50.0)

- **A12 : santé des disques et mises à jour en attente**, dans « Fiche de la machine » (devenue un dossier `machine_info/` : `mod.rs`, `health.rs`, `updates.rs`). Deux cases : « Lire la santé des disques (S.M.A.R.T.) » (cochée par défaut) ajoute une ligne « Santé du disque » par disque physique (*Bon état*, *À surveiller*, *Défaillant*, avec température, heures, usure) ; « Chercher les mises à jour en attente » (décochée) ajoute le nombre de mises à jour dont celles de sécurité, et la liste dans le texte. Sources : `smartctl -j` (Linux), `Get-PhysicalDisk` et compteurs de fiabilité (Windows), `diskutil info -all` (macOS) ; `apt list --upgradable` ou `dnf check-update`, Windows Update par PowerShell, `softwareupdate -l`. Un disque défaillant ou à surveiller et les mises à jour de sécurité alimentent le bloc « À surveiller ». Quand la lecture est impossible (smartmontools absent, droits insuffisants), la ligne dit pourquoi et comment y remédier. Rien n'est installé. Le rapport complet de diagnostic n'active aucune des deux cases. L'export PDF et la comparaison avec le relevé précédent de l'audit existaient déjà (boutons communs).
- Tests : 6 pour la santé des disques (SSD sain, secteurs réalloués, état défaillant, usure, NVMe, droits refusés, relevés Windows et macOS), 4 pour les mises à jour (apt, dnf, Windows, macOS, liste abrégée) et 1 pour les options. Vérifié en ligne de commande sous Linux : 67 mises à jour dont 65 de sécurité lues avec apt, et la raison affichée quand `smartctl` est absent. **Non vérifiés sur une vraie machine** : `smartctl` (absent ici ; le format JSON suit sa documentation), PowerShell sous Windows et `diskutil` / `softwareupdate` sous macOS : seuls leurs lecteurs de sortie sont testés, sur des exemples écrits à la main.

## 2026-12-24 (v0.49.0)

- **A9 : capture de paquets, suivre le flux TCP et détecter des anomalies**. (1) Le détail d'un paquet TCP gagne la section « Suivre le flux TCP » : la conversation entière remise dans l'ordre (client = auteur du premier SYN), volume par sens, texte de chaque côté, retransmissions et recouvrements dédoublonnés, numéros de séquence rebouclés gérés, trous signalés, TLS annoncé comme chiffré, 256 Kio gardés au plus par sens (nouveau fichier `packet_capture/flow.rs`, qui lit aussi les segments TCP et les messages ARP sans produire de texte). (2) La synthèse ajoute une ligne « Anomalies détectées » et la liste dans le texte : balayage de ports (15 ports ou plus d'une même machine), balayage du réseau (20 machines privées ou plus sur un même port), adresse IP annoncée par deux adresses MAC (sondes ARP ignorées) et identifiants envoyés en clair (FTP `PASS`, HTTP `Authorization: Basic`, secret jamais affiché), avec pour chacun l'explication innocente possible (nouveau fichier `packet_capture/anomalies.rs`). Les statistiques par conversation et le décodage TLS existaient déjà.
- **Interface** : dans le détail d'un paquet, les lignes longues gardent leurs retours à la ligne (police à chasse fixe, défilement au-delà de 22 rem), ce qui profite aussi au « Contenu lisible » des échanges HTTP.
- Tests : 8 pour `flow.rs` (IPv4/IPv6, ARP, conversation dans les deux sens, retransmissions, trous, boucle des numéros de séquence, plafond, texte lisible), 6 pour `anomalies.rs` (navigation normale sans fausse alerte, seuils exacts, réseau privé contre sites publics, ARP, identifiants sans fuite du secret, tri) et 3 pour la mémoire de capture. Non essayé dans l'application réelle : libpcap n'est pas installée dans l'environnement de développement, la capture elle-même n'a donc pas pu être lancée ; la lecture des paquets est testée sur des trames fabriquées.

## 2026-12-24 (v0.48.0)

- **A7 (2/2) : préchargement HSTS**, dans « En-têtes HTTP et sécurité » (devenu un dossier `http_headers/` : `mod.rs` et `preload.rs`). (1) Quand l'en-tête `Strict-Transport-Security` est présent, une ligne « HSTS preload (en-tête) » dit s'il remplit les conditions de la liste des navigateurs (`max-age` d'au moins un an, `includeSubDomains`, `preload`) ; information seulement, la note de sécurité ne change pas. (2) Nouvelle case, décochée par défaut, « Vérifier aussi l'inscription à la liste de préchargement HSTS » : interroge `hstspreload.org` (domaine sans `www.`, 8 s au plus) et croise l'état (inscrit, en attente, non inscrit, refusé, retiré, statut inédit conservé tel quel) avec l'en-tête : un domaine inscrit dont l'en-tête ne remplit plus les conditions est signalé « À améliorer ». Sans objet pour une adresse IP, un nom local ou une réponse en http:// ; si le service est injoignable, l'outil continue et l'écrit dans le tableau.
- Tests : 7 nouveaux (lecture de l'en-tête, statuts, hôtes et domaines, croisement état/en-tête, requête contre un faux service local, erreurs lisibles, rendu complet). Le vrai service `hstspreload.org` n'est pas joignable depuis l'environnement de développement : la forme de sa réponse (`{"status": …}`) est celle de sa documentation publique et n'a pas été vérifiée en direct.

## 2026-12-24 (v0.47.0)

- **A7 (1/2) : versions de TLS et suites de chiffrement acceptées**, dans l'outil « Certificat TLS d'un serveur ». Nouvelle case « Tester aussi les versions de TLS et les suites de chiffrement acceptées » : l'outil ouvre une soixantaine de connexions courtes (par paquets parallèles, 5 s au plus) et envoie ses propres `ClientHello`, une version et une suite à la fois, de SSL 3.0 à TLS 1.3, puis lit la réponse (`ServerHello` ou alerte ; TLS 1.3 reconnu par l'extension `supported_versions`). Rien n'est négocié jusqu'au bout. Les suites sont classées Fort / Correct / Faible / Dangereux (RC4, DES, export, NULL, anonymes ; 3DES, CBC, RSA statique, SHA-1). Le tableau gagne les versions acceptées, les versions abandonnées encore acceptées, le décompte des suites par niveau, les essais restés sans réponse et une évaluation (Bonne / À améliorer / Mauvaise) ; le texte liste les suites (les plus risquées d'abord) et donne des conseils (POODLE, RFC 8996, SWEET32, confidentialité persistante, TLS 1.3 absent). Refusé avec la liste « Surveiller plusieurs serveurs » (un seul serveur à la fois).
- **Code** : `tls_cert.rs` devient un dossier `tls_cert/` (`mod.rs` : lecture de la chaîne, `probe.rs` : sondage). L'historique des changements demandé par A7 est déjà couvert par le bouton commun « Comparer avec le relevé précédent ».
- Tests : 9 pour le sondage (structure du `ClientHello`, lecture des réponses, cohérence de la table des suites, serveur rustls réel noté « Bonne », faux serveur d'un autre âge noté « Mauvaise », serveur muet, port fermé, règles de notation) et 1 pour l'outil. Vérifié dans l'application réelle contre deux serveurs OpenSSL (moderne : « Bonne » ; permissif avec TLS 1.0/1.1, RSA statique et suites anonymes : « Mauvaise »). Reste pour A7 : HSTS preload.

## 2026-12-24 (v0.46.0)

- **A6 : scanner de ports, versions et export Nmap**. (1) Les bannières lues (SSH, en-tête `Server` des serveurs web, accueil FTP) sont rapprochées d'une courte liste de cas documentés (OpenSSH « regreSSHion », Apache 2.4.49/2.4.50, nginx avant 1.20.1, IIS avant 10, vsftpd 2.3.4, ProFTPD 1.3.5 et antérieur, versions fin de vie) : le niveau de la colonne Risque est relevé et le Conseil précise « Version : … » (nouveau fichier `network_tools/versions.rs`) ; le texte rappelle qu'une bannière ne montre pas les correctifs rapportés par une distribution. (2) Nouveau bouton « Exporter en XML Nmap » : le résultat est écrit au format `nmaprun` 1.05 (hôte, ports ouverts avec service, produit, version et bannière, ports fermés ou sans réponse) lisible par Zenmap, Metasploit ou les outils d'inventaire (nouveau fichier `network_tools/nmap_xml.rs`, `scanner="multitool"`). (3) La comparaison avec le scan précédent est celle, commune à tous les outils, du bouton « Comparer avec le relevé précédent ».
- **Cœur** : nouveau type `Download` et `Output::with_download(label, extension, kind, content)` : fichier à enregistrer tel quel, avec un bouton dédié dans l'interface (`#export-download`) et la commande `export_data` (format `download`). Un résultat enregistré avant l'ajout du champ se relit sans erreur.
- Tests : 7 pour les versions, 6 pour le XML Nmap (structure, services, dates, échappement avec relecture par un lecteur XML, IPv6), 3 pour le scanner et 1 pour le cœur. Un test existant utilisait OpenSSH 9.6, désormais signalé : il passe à 9.9.

## 2026-12-24 (v0.45.2)

- **Passe de commentaires terminée (2/2)** : les 245 dernières fonctions sans commentaire sont documentées en français (audits Windows et Linux, diagnostic réseau, RDAP, TLS, DNS, ports d'écoute, captures de paquets, décodeurs d'applications, mises à jour, ligne de commande, fichiers hosts, doublons, traducteur…). Plus aucune fonction publique ou privée de premier niveau n'est sans commentaire (hors méthodes de traits et tests). Commentaires uniquement : aucun changement de comportement (vérifié automatiquement par comparaison avec la version précédente). Au passage, deux avertissements de `cargo doc` (une adresse web nue et un lien vers un élément privé) sont corrigés.

## 2026-12-24 (v0.45.1)

- **Passe de commentaires (1/2)** : 108 fonctions documentées en français (convertisseur de formats, effaceur sécurisé, renommage en masse, analyse d'e-mails, moniteur de ping, récepteur syslog, filtre et décodeur de la capture de paquets, requêtes DNS). Commentaires uniquement : aucun changement de comportement (vérifié automatiquement par comparaison avec la version précédente).

## 2026-12-24 (v0.45.0)

- **C11 : effaceur sécurisé de fichiers** (nouvel outil, famille Fichiers, 50 outils). Écrase (1, 3 ou 7 passages, synchronisés) puis supprime un fichier ou tous les fichiers d'un dossier, après un aperçu à cocher et une confirmation renforcée (bouton rouge). Garde-fous : liens, racine de disque, dossiers système, dossier personnel refusés ; fichier modifié entre l'aperçu et le clic ignoré. L'outil dit clairement que l'écrasement n'est pas fiable sur SSD, clé USB, systèmes de fichiers à copie sur écriture et dossiers synchronisés. 8 tests, vérifié dans l'application réelle ; aucun logiciel de récupération essayé.

## 2026-12-24 (v0.44.0)

- **C13 terminé : rangement de dossier** (nouvel outil, famille Fichiers, 49 outils). Range les fichiers d'un dossier par type (Images, Documents, Vidéos, Musique, Archives, Programmes, Autres), par année, par mois de modification ou par extension, après un aperçu à cocher. Jamais d'écrasement, fichiers cachés et système laissés en place, racine d'un disque refusée, bouton pour tout remettre en place. Dates à l'heure locale de l'ordinateur : la bibliothèque `jiff` active sa lecture du fuseau système (`tz-system`). 9 tests, vérifié dans l'application réelle (déplacement, retour arrière, fuseau de Paris) sous Linux ; le fuseau système n'est pas testé sous Windows ni macOS.
- `bulk_rename` : ses fonctions `list_files` et `parse_extensions` sont partagées avec le rangement (aucun changement de comportement).

## 2026-12-24 (v0.43.0)

- **C17 terminé : convertisseur de formats** (nouvel outil, famille Texte, 48 outils). Convertit entre JSON, YAML, CSV et XML en gardant l'ordre des clés ; détection automatique du format ; CSV RFC 4180 (guillemets, séparateur deviné, BOM) avec nombres et booléens reconnus seulement s'ils se réécrivent à l'identique ; XML avec attributs (`@nom`), texte mêlé (`#text`) et listes ; remarques sous le résultat pour tout ce qui est simplifié (commentaires YAML, cellules CSV imbriquées, cellules pouvant être lues comme formules, noms XML corrigés). Nouvelles dépendances directes `serde_norway` (YAML) et `quick-xml` (déjà présente par ailleurs). 23 tests unitaires, aller-retour CSV→JSON→CSV et XML→JSON→XML identiques, vérifié dans l'application réelle.
- Cœur et interface : nouveau champ `Output.copy` (`Output::with_copy`) : le bouton « Copier le résultat » copie ce texte à la place de tout le résultat, pour que la copie d'une conversion ne contienne pas le récapitulatif.
- Journal : les dates des entrées des versions 0.20.0 à 0.42.1 sont corrigées (elles indiquaient le 25 décembre, les modifications datent du 24).

## 2026-12-24 (v0.42.1)

- **Intégration continue** : quand GitHub annule les tests macOS faute de machine disponible, les compilations (installateurs Windows, Linux, macOS) n'étaient plus lancées du tout (« needs: tests » voyait un résultat « annulé »). La compilation démarre désormais sauf échec réel des tests (`if: !cancelled() && needs.tests.result != 'failure'`). Important pour une publication : un tag `vX.Y.Z` ne risque plus de rester sans installateurs à cause d'une file d'attente macOS.
- Correctif immédiat : la ligne de version de `Cargo.toml` avait été abîmée par une substitution ratée dans le premier envoi de la 0.42.1 (la compilation échouait) ; elle est rétablie.

## 2026-12-24 (v0.42.0)

- **C10 : analyseur de liens et de courriels** (nouvel outil, famille Sécurité, 47 outils). Mode lien : adresse déguisée (« @ », IP en décimal/hexadécimal/octal), punycode et homographes, imitation de marques (une cinquantaine, avec leurs domaines officiels), terminaisons à risque, raccourcisseurs, double extension, redirection ouverte, caractères invisibles, liens neutralisés. Mode courriel : SPF/DKIM/DMARC, De / Répondre à / Return-Path, nom affiché trompeur, chemin des relais et adresse d'origine probable. Verdict en tête, constats triés par gravité. Aucun accès réseau, le lien n'est jamais visité. Nouvelle dépendance directe `idna` (déjà présente via ureq).
- Interface : dans les tableaux de résultats, les cellules de plus de 48 caractères passent à la ligne au lieu de forcer un défilement horizontal.

## 2026-12-24 (v0.41.0)

- **A16 terminé : fuseaux horaires** dans la boîte à outils d'encodage. Conversion d'une date et d'une heure entre fuseaux (noms de villes, identifiants IANA, décalages fixes), heure d'été gérée et expliquée, changement de jour signalé, heures inexistantes ou doubles lors des changements d'heure signalées. Base IANA intégrée par la bibliothèque `jiff`. Dates de changement d'heure recoupées avec Python.
- Correctif de forme : l'analyse du séparateur « → » est simplifiée (avertissement clippy corrigé juste après le premier envoi).
- Documentation : C5 (suivi d'expiration de domaines) était déjà fait en v0.15.0 (mode « Surveiller plusieurs domaines » de Whois / RDAP) ; la feuille de route le dit désormais.

## 2026-12-24 (v0.40.0)

- **A16 / C17 : générateur de QR codes** (nouvel outil, famille Texte, 46 outils). Texte ou adresse web, Wi-Fi (mot de passe masqué, jamais enregistré ni affiché), e-mail, téléphone, position GPS ; quatre niveaux de correction d'erreurs ; code dessiné noir sur blanc dans tous les thèmes ; bouton « Enregistrer l'image (SVG) » ; dessin en demi-blocs dans `multitool-cli` et `--format svg`. Chaque code est relu par un décodeur indépendant dans les tests (`rqrr`) ; vérifié aussi dans l'application réelle (affichage, bouton, fichier SVG). Pas essayé avec un vrai téléphone.
- Cœur : nouveau type `Matrix` et `Output::with_matrix` (image en modules noirs et blancs) ; `multitool_export::render_svg` ; commande `export_data` au format `svg`. « Exporter en PDF » passe par l'impression quand le résultat contient une image.

## 2026-12-24 (v0.39.0)

- **A16 (début) : boîte à outils d'encodage.** Nouvelles opérations « Mots de passe aléatoires » (longueur, nombre, `simple`, `lisible` ; tirage sans biais ; entropie et temps de casse) et « Force d'un mot de passe » (champ masqué jamais enregistré ; estimation tenant compte des motifs : répétitions, suites, clavier, années, mots courants). La vérification de signature JWT accepte désormais une clé publique PEM ou un certificat pour RS256/384/512, PS256/384/512, ES256, ES384 et EdDSA (clé privée refusée, confusion HS256/clé publique bloquée). L'outil devient un dossier `encoding_toolbox/` (`mod.rs`, `password.rs`, `jwt_keys.rs`, jeux d'essai OpenSSL) ; dépendance directe `ring` (déjà présente via rustls). Le champ « Secret HMAC » devient une zone de texte pour accueillir une clé PEM. Reste pour A16 : QR code et fuseaux horaires.

## 2026-12-24 (v0.38.0)

- **B10 : accessibilité des tableaux.** Légende pour lecteur d'écran sur chaque tableau (nombre de lignes et de colonnes), flèches ↑ ↓ / Début / Fin entre les cases à cocher des tableaux sélectionnables, libellés de cases plus précis (« Sélectionner 5, 0.0.0.0, publicite.exemple.com »). Vérifié dans l'application réelle au clavier ; pas essayé avec un vrai lecteur d'écran.

## 2026-12-24 (v0.37.0)

- **B3 : favoris et profils de réglages.** Étoile à côté du titre de chaque outil (groupe « Favorites » en tête de la liste), et profils nommés par outil : « Enregistrer… », menu « Profil », « Supprimer » avec confirmation ; jamais de champ confidentiel enregistré ; boîte de saisie accessible. Deux actions dans la palette de commandes. Nouveau fichier `ui/js/profiles.js`. Vérifié dans l'application réelle (ajout/retrait de favori, enregistrement, remplacement signalé, application, suppression, outil sans champ).

## 2026-12-24 (v0.36.0)

- **A11 : « Voisins réseau (ARP) » repère les appareils inconnus.** Nouveau champ « Appareils connus » (adresse MAC + nom) : colonne « Appareil » (nom ou INCONNU), compteurs d'inconnus et d'appareils absents ; alerte renforcée quand la passerelle partage son adresse MAC (usurpation ARP possible). 2 + 1 tests ; aide « ? » refaite avec capture ; variable d'essai `MULTITOOL_ARP_FILE`.

## 2026-12-24 (v0.35.0)

- **C16 : nouvel outil « Journaux d'événements »** (famille Système) : erreurs et avertissements récents du journal Windows (PowerShell) ou systemd (`journalctl`), regroupés par message avec nombre d'occurrences, sources les plus bavardes, lecture seule, absent sous macOS. Aide « ? » avec capture, README (45 outils) et docs à jour. Lecture des vrais journaux non vérifiée ici (pas de Windows ni de journal systemd).

## 2026-12-24 (v0.34.0)

- **C15 : nouvel outil « Éditeur du fichier hosts »** (famille Réseau) : liste, ajoute, désactive, réactive et supprime des lignes sans toucher au reste (commentaires, BOM, fins de ligne), copies de sécurité (`.multitool-original` et `.multitool-precedent`), refus si le fichier a changé entre-temps, alertes sur les sites connus détournés et les noms en double. Aide « ? » avec capture, README (44 outils) et docs à jour.

## 2026-12-24 (v0.33.1)

- **Correction des tests Windows de la compilation GitHub** (5 tests rouges sous Windows, verts sous Linux ; les anciens « échecs » macOS étaient seulement des runners macOS non obtenus par GitHub, sans rapport avec le code).
  - `dhcp_check` : sous Windows, l'ICMP « port inaccessible » d'un envoi précédent faisait échouer la lecture suivante (« connexion réinitialisée », erreur 10054). La sonde l'ignore désormais et continue d'écouter (correction réelle, pas seulement du test).
  - `port_scan` : sous Windows un port fermé met jusqu'à ~2 s à refuser (le système réessaie le SYN) ; avec un délai court il est compté « sans réponse ». Les deux tests concernés utilisent un délai adapté ; comportement documenté dans `docs/outils.md`.
  - `startup_manager` : le test utilisait `/bin/sh`, inexistant sous Windows ; il utilise maintenant l'exécutable du test lui-même.

## 2026-12-24 (v0.33.0)

- **C13 (première partie) : nouvel outil « Renommage en masse »** (famille Fichiers) : sept transformations, aperçu obligatoire, jamais d'écrasement ni de nom invalide, vérification de chaque fichier au moment du clic. Aide « ? » avec capture, README (43 outils) et docs à jour.

## 2026-12-24 (v0.32.0)

- **B5 : palette de commandes (`Ctrl+Maj+P`).** Outils, thème clair/sombre/automatique, contraste élevé, 18 styles (noms lus dans les réglages), taille de l'interface, et actions de l'outil affiché (exécuter, copier, exports, aide, comparer). Nouveau fichier `ui/js/palette.js` ; accessible (rôles combobox / listbox, navigation au clavier). Vérifiée dans l'application réelle.

## 2026-12-24 (v0.31.0)

- **B6 : ligne de commande.** Nouvelle crate `multitool-cli` (exécutable `multitool-cli`) : `list`, `info <outil>`, `run <outil> --champ valeur`, sortie texte, JSON ou CSV, avancement sur stderr, codes de sortie 0/1/2, secret lu sur l'entrée standard. La compilation des versions (`build.yml`) joint désormais `multitool-cli-<système>` aux installateurs. 7 tests ; essais réels sur plusieurs outils. Documenté dans `docs/utilisation.md`.

## 2026-12-24 (v0.30.0)

- **C12 : nouvel outil « Moniteur de processus »** (famille Système) : les programmes les plus gourmands en mémoire ou processeur, regroupés par nom, lecture seule. Aide « ? » avec capture, README (42 outils) et docs à jour.

## 2026-12-24 (v0.29.0)

- **C9 : nouvel outil « Mot de passe compromis »** (famille Sécurité) : vérification dans la base Have I Been Pwned par k-anonymat (le mot de passe ne quitte jamais l'ordinateur). Nouveau type de champ `Secret` (saisie masquée, non mémorisée, absente de l'historique et des rapports). Aide « ? » avec capture, README (41 outils) et docs à jour.

## 2026-12-24 (v0.28.0)

- **C14 : nouvel outil « Comparateur de dossiers »** (famille Fichiers) : fichiers manquants, en trop ou différents entre deux dossiers, comparaison du contenu octet par octet, lecture seule. Aide « ? » avec capture, README (40 outils) et docs à jour.

## 2026-12-24 (v0.27.0)

- **C17 (partie 2) : nouvel outil « Comparateur de textes »** (famille Texte) : différences ligne par ligne, contexte, options espaces et majuscules. Aide « ? » avec capture, README (39 outils) et docs à jour.

## 2026-12-24 (v0.26.0)

- **C17 (partie 1) : nouvel outil « Testeur d'expressions régulières »** (famille Texte) : correspondances, groupes, positions et remplacement. Dépendance ajoutée : `regex`. Aide « ? » avec capture, README (38 outils) et docs à jour.

## 2026-12-24 (v0.25.0)

- **C8 : nouvel outil « Test de l'heure (NTP) »** (famille Réseau) : écart de l'horloge de la machine face à quatre serveurs de temps publics (et un serveur au choix), écart médian et verdict. Aide « ? » avec capture, README (37 outils) et docs à jour.

## 2026-12-24 (v0.24.0)

- **A4 (partie) : Test de latence, gigue et verdict visioconférence.** Nouvelle colonne « Gigue » (écart moyen entre deux mesures successives) et ligne « Visioconférence (Teams, Zoom, Meet) » : latence, gigue et pertes sont jugées ensemble, le pire critère décide et il est nommé. Correction : le commit v0.23.0 contenait ce code à moitié fini avec un test à ajuster, corrigé ici. Reste de A4 : débit multi-flux.

## 2026-12-24 (v0.23.0)

- **A3 : Test DNS approfondi.** Colonne « DNSSEC (signature invalide) » (un DNS qui valide refuse `dnssec-failed.org`) et colonne « DNS sur HTTPS (DoH) » pour les quatre grands DNS publics. La comparaison avec le DNS de la box existait déjà (ligne « Cette machine » face aux DNS publics). Lecture de la réponse testée sur des paquets écrits à la main et sur un faux serveur HTTP.

## 2026-12-25 (documentation)

- **Mises à jour liées aux étiquettes uniquement** : vérification des workflows. La publication des installateurs (`build.yml`) et la mise à jour du dépôt APT (`apt.yml`) ne se déclenchent que sur une étiquette `v*` ; le logiciel lit la dernière version GitHub. Rien à changer, comportement documenté dans `docs/installation.md`.

## 2026-12-24 (v0.22.0)

- **A5 (suite) : carte du trajet dans le Traceroute.** La carte zoomable de la géolocalisation affiche maintenant le trajet : ligne rouge et points numérotés (un par saut localisé), bouton « Zoom sur le trajet ». Nouvelle colonne « Position » (latitude, longitude) dans le tableau. Aide « ? » et capture mises à jour (capture faite avec un faux traceroute et un faux service de localisation).

## 2026-12-24 (v0.21.0)

- **A5 : Traceroute avec pays et opérateur par saut.** Deux colonnes « Pays » et « Opérateur » (fournisseur et numéro d'AS, via ipwho.is, requêtes en parallèle, 6 s maximum) et une ligne « Pays traversés » dans le résumé. Les sauts locaux ne sont pas envoyés au service. Si le service ne répond pas, les colonnes affichent « — » sans bloquer le résultat. La carte du trajet reste à faire.

## 2026-12-24 (v0.20.0)

- **C1 + A1 (fuites) : nouvel outil « Test de fuite DNS et IP »** (famille Internet) : IPv4 et IPv6 publiques, résolveurs DNS vus d'internet, verdict « fuite DNS / fuite IPv6 probable » avec un VPN actif. Aide « ? », README (36 outils) et docs à jour. Appels réels non testables hors ligne (voir `docs/outils.md`).

## 2026-12-24 (v0.19.0)

- **C2 + A2 : nouvel outil « Analyseur Wi-Fi »** : réseaux visibles (signal, qualité, canal, bande, sécurité), repérage du vôtre, encombrement de son canal, canal conseillé par bande, alerte sur les réseaux ouverts. Linux (`nmcli`), Windows (`netsh`), macOS (`airport` quand il existe). Aide « ? » avec capture, README (35 outils) et docs à jour.

## 2026-12-24 (v0.18.0)

- **B1 : nouvel outil « Rapport complet de diagnostic »** (famille Réseau, en tête) : enchaîne 9 contrôles (connexion, adresse publique, position, DNS, latence, machine, audit, ports, voisins) en un rapport unique, récapitulatif + détail, exportable en PDF. Une section en échec n'arrête pas les autres. Aide « ? » avec capture.
- Dans le code : les modules `diagnosis`, `dns_test` et `latency` sont visibles des autres modules ; `security_audit::default_report`.

## 2026-12-24 (v0.17.3)

- **D1 : tests sur les trois systèmes** : le job de tests tourne désormais sur Ubuntu, Windows et macOS (Windows et macOS en observation : un échec y est signalé sans bloquer, le temps de corriger ce que ces tests révèlent).
- Passe de documentation : 27 fichiers commentés (noyau, désinstalleur, scanner de fichiers, vidéo, ping, ARP, DHCP…), aucune ligne de code modifiée.
- `docs/idees.md` devient la **feuille de route** : 44 idées numérotées, validées, avec leur état.

## 2026-12-23 (v0.17.2)

- **Revue du code** : lancement de commandes système regroupé dans le noyau (`hidden_command`, `command_text` : 14 copies supprimées ; la vérification de signature Authenticode ne fait plus clignoter de console sous Windows), fonction `hex` partagée, clones inutiles retirés, analyse des archives ZIP découpée en fonctions courtes (`scan_entries`, `report`…), en-têtes de documentation ajoutés aux trois fichiers qui en manquaient.
- Nouveau document `docs/idees.md` : pistes d'amélioration outil par outil, fonctions transversales, nouveaux outils envisageables (à valider), qualité.
- Limite : la passe de commentaires sur les ~700 fonctions non documentées reste à faire.

## 2026-12-22 (v0.17.1)

- **Carte zoomable** dans la géolocalisation d'IP : boutons + / −, molette, double-clic, glisser-déplacer, clavier, « Zoom sur l'épingle » et « Monde entier ». Fond de carte plus précis (Natural Earth 50 m) avec les frontières des pays ; l'épingle garde sa taille à l'écran ; quadrillage qui s'affine avec le zoom. Limite : pas de noms ni de rues (utiliser le lien OpenStreetMap).
- Tests e2e du zoom (boutons, centrage, taille de l'épingle, glisser, clavier, molette, bornes) et capture d'aide refaite.

## 2026-12-22 (v0.17.0)

- **Nouvel outil : Géolocalisation d'une adresse IP** (famille Internet, demandé par l'utilisateur) : pays et drapeau, région, ville approximative, coordonnées avec lien OpenStreetMap, fuseau horaire et heure locale, fournisseur, organisation, ASN. Accepte une IP, un nom de site ou rien (= votre adresse publique). Refuse les adresses non publiques avec une explication. Service `ipwho.is`.
- Le résultat s'ouvre sur une **carte du monde à plat avec une épingle rouge** sur l'endroit localisé (carte intégrée en SVG, aucune image ni service de cartes à charger ; variable `MULTITOOL_GEO_URL` pour remplacer l'adresse du service, utilisée par les tests et la capture d'aide). S'affiche dans tout outil dont le tableau contient une ligne « Coordonnées ».
- Les adresses IP des autres outils proposent « Géolocalisation IP » dans le menu « Envoyer vers… ».
- Aide « ? » avec capture, README (33 outils) et documentation mises à jour. Limite : l'appel réel à `ipwho.is` n'a pu être testé depuis le bac à sable (analyse de la réponse et requêtes testées avec un faux serveur local).

## 2026-12-21 (v0.16.1)

- Les **32 captures de l'aide « ? »** sont refaites avec la version actuelle (boutons Export CSV/JSON et Comparer, nouvelles colonnes : Risque, Conseil, Nature, Profil…).
- Ping continu : « État » et « Pannes » placées avant « Historique », qui reste la dernière colonne (le tableau ne bouge pas quand l'historique grandit).
- Tests e2e adaptés (colonnes du ping et du scanner de ports, deux boutons « Parcourir » dans le vérificateur d'intégrité, course corrigée dans le test traceroute).

## 2026-12-20 (v0.16.0)

Huitième lot : fin de l'approfondissement des outils.

- **Ports en écoute** : colonnes Risque (conseil pour les services sensibles exposés) et Chemin du programme (Linux).
- **Voisins réseau (ARP)** : la passerelle est repérée, colonne « Origine probable » (Docker, VM, Wi-Fi privé).
- **Ping continu** : colonnes État (en ligne / instable / hors ligne) et Pannes (3 pertes d'affilée ou plus).
- **Boîte à outils d'encodage** : UUID v4, CRC-32 et Adler-32, vérification de signature JWT HS256 (HMAC-SHA256 testé avec le vecteur RFC 4231). Nouvelle dépendance : `getrandom`.
- **Traducteur** : estimation locale de la langue du texte (écritures + mots courants) affichée en mode « détection automatique ».
- Non retouchés car déjà complets : détecteur de doublons (empreinte partielle puis complète), capture de paquets (filtres, synthèse, export pcap/csv), récepteur syslog (filtres, synthèse, export). Pistes qui exigent internet ou des droits que le bac à sable n'offre pas (réputation de hachages, DNS DoH, vérification de versions de TLS distantes…) : non faites.

## 2026-12-20 (v0.15.0)

Septième lot : outils Internet, Système, Fichiers et Sécurité approfondis.

- **Whois / RDAP** : surveillance de plusieurs domaines (tableau d'échéances trié, 30 au plus).
- **Fiche de la machine** : modèle, carte mère, BIOS/UEFI, carte graphique (Windows), batterie (charge, santé, cycles) et bloc « À surveiller » (RAM, disques, redémarrage, batterie). Lecture Linux testée sur de faux fichiers `/sys` ; version Windows (PowerShell) non vérifiée ici.
- **Gestionnaire de démarrage** : colonne « Conseil » (inutile / à conserver / fichier introuvable).
- **Vérificateur d'intégrité** : SHA-512 et vérification par fichier de sommes (formats GNU et BSD).
- **Analyseur d'espace disque** : répartition par type de fichier et gros fichiers non modifiés depuis plus d'un an.
- **Audit de sécurité** : score sur 100 avec note A à E et trois priorités.
- 408 tests unitaires.

## 2026-12-20 (v0.14.0)

Sixième lot : trois outils Internet / Sécurité approfondis.

- **Requêtes DNS détaillées** : nouveau type « Sécurité du courrier » (MX, SPF, DMARC, DKIM avec sélecteur) avec verdict par contrôle et score en pourcentage.
- **En-têtes HTTP** : note de sécurité A à F, analyse de la CSP (jokers, data:, object-src), du CORS et de la chaîne de redirections (http → https, https → http).
- **Certificat TLS** : surveillance de plusieurs serveurs à la fois (tableau trié par expiration, 40 au plus).
- Tests hors ligne avec faux serveur DNS et jeux d'en-têtes. Non vérifié : sites réels (pas d'internet dans le bac à sable).

## 2026-12-20 (v0.13.0)

Cinquième lot : quatre outils réseau approfondis.

- **Fabricant d'une adresse MAC** : colonne « Origine probable » (Docker, QEMU/KVM, VirtualBox, VMware, Hyper-V, Wi-Fi privé) et « Autres écritures » (Windows, Cisco).
- **Calculateur de sous-réseaux** : plan **VLSM** par besoins (du plus grand au plus petit, blocs alignés) et **comparaison** avec un autre réseau (identique, contenu, chevauchement, distinct), IPv4 et IPv6.
- **Traceroute** : nom de chaque routeur (DNS inverse avec délai), zone (local / CGNAT / internet), écart de temps entre sauts et signalement du plus gros saut.
- **Scanner de ports** : colonnes **Risque** et **Conseil**, versions de services lues dans les bannières (SSH, FTP, en-tête `Server` des ports web via `HEAD`) et profils de ports `courants`, `web`, `bases`, `admin`.
- Tests unitaires pour chaque ajout (395 tests). Test e2e du scanner de ports adapté aux nouvelles colonnes.

## 2026-12-20 (v0.12.3)

Quatrième lot : approfondissement de « Test de latence et de débit ».

- Colonnes **Médiane** et **Profil** (graphique en blocs ▁…█ des mesures successives, `·` pour une perte).
- **Bufferbloat** : avec la mesure du débit descendant, la latence vers 1.1.1.1 est mesurée pendant le téléchargement et comparée à la latence au repos (note A à D avec conseil).
- Nouvelle case **débit montant** (envoi de 8 Mo vers `speed.cloudflare.com/__up`).
- Tests hors ligne : médiane, profil, notes de bufferbloat, envoi contre un serveur HTTP local. Non vérifié : les mesures réelles vers Cloudflare (pas d'internet dans le bac à sable).

## 2026-12-20 (v0.12.2)

Troisième lot : approfondissement de « Test DNS ».

- Trois colonnes par serveur : **Noms inexistants** (détection du détournement de NXDOMAIN par une requête sur un nom aléatoire), **DNSSEC** (requête EDNS0 avec bit DO, lecture du drapeau AD) et **DNS chiffré (DoT)** (port 853). Explications ajoutées sous le tableau.
- Tests hors ligne avec faux serveurs DNS locaux (détournement, requête DNSSEC, drapeau AD). Non vérifié ici : le comportement des vrais DNS publics (pas d'accès internet dans le bac à sable).

## 2026-12-20 (v0.12.1)

Deuxième lot : approfondissement de « Informations sur ma connexion ».

- Nouvelle colonne **Nature** des cartes (Wi-Fi, filaire, VPN/tunnel, virtuelle, boucle locale), détection d'un **VPN** probable et état de l'**IPv6** (globale / locale / absente).
- **Fournisseur d'accès, ASN et localisation approximative** de l'adresse publique (service `ipwho.is`, en plus de `api.ipify.org`), avec message clair si le service est injoignable. Lecture de la réponse testée hors ligne ; l'appel réseau lui-même n'a pas pu être vérifié depuis le bac à sable (pas d'accès internet).

## 2026-12-19 (v0.12.0)

Premier lot de l'approfondissement des outils (demandé par l'utilisateur : « approfondir chaque outil au maximum »).

- **Export CSV et JSON pour tous les outils** (en plus du PDF). CSV pour tableur français (`;`, BOM UTF-8) avec protection contre l'injection de formules ; JSON avec outil, date, version et lignes en objets. Fonctions `render_csv` / `render_json` (`crates/export`), commande `export_data`.
- **Historique conservé entre deux lancements** (5 relevés par outil, `ui/js/history.js`) et **comparaison avec le relevé précédent** (nouveau / disparu / modifié) pour les mêmes réglages. Le tableau de bord montre aussi les résultats et alertes d'un lancement précédent (alertes gardées 7 jours, avec leur âge).
- **« Envoyer vers… »** : adresses IP, noms de domaine et adresses MAC des résultats se transmettent à l'outil adapté, champ rempli, sans lancement automatique (`ui/js/links.js`).
- **Nouvel outil : Diagnostic réseau en un clic** (proposé puis accepté par l'utilisateur) : six maillons testés dans l'ordre (adresse, passerelle, DNS, internet par IP, web, qualité), conclusion et conseil en clair. 32 outils ; aide « ? » et capture ajoutées. Placé juste après « Informations sur ma connexion ».
- Vérifié : tests unitaires (CSV, JSON, conclusions du diagnostic, détection des valeurs), e2e `e2e_export`, `e2e_history`, `e2e_links`. Le diagnostic a tourné dans l'application : sur ce poste sans internet il désigne correctement le DNS. **Non vérifié** : le diagnostic sous Windows et macOS (sur une vraie connexion avec passerelle qui filtre), et les boîtes « Enregistrer sous » (les fichiers ont été écrits par la commande, pas par la boîte).

## 2026-12-18 (v0.11.2)

- **Apparence par défaut : sombre + Terminal** (demandé par l'utilisateur), au lieu de Automatique + Multitool. Cela concerne les premiers lancements ; un choix déjà enregistré (mode, style, contraste, taille) est conservé. Le contraste élevé suit toujours le système tant qu'il n'est pas réglé à la main.
- Vérifié : nouvelle suite e2e `e2e_default` (premier lancement, menu synchronisé, un choix de l'utilisateur reste prioritaire) et les suites design, tableau de bord, taille et aide.

## 2026-12-18 (v0.11.1)

- **Plage de zoom revue** (demandé par l'utilisateur) : de 75 % à 125 % par pas de 5 % (75, 80, … 100 par défaut, … 125). Avant : 85 à 150 % en cinq crans. Une ancienne valeur enregistrée (ex. 150 %) est ramenée à la taille permise la plus proche. `Ctrl` + `+` / `-` avancent de 5 % ; `Ctrl` + `0` revient à 100 %.
- **Tableau de bord sur toute la largeur** (demandé, d'après une capture en 1920 px) : la limite de largeur de 1180 px laissait une grande zone vide à droite, qui changeait avec le zoom. Elle est supprimée : les tuiles occupent toute la place.
- Vérifié (e2e_scale, 17 contrôles) : onze tailles, rapports de taille réels (1,25 et 0,75), plafond 125 % et plancher 75 %, ancienne valeur 150 → 125, tableau de bord collé au bord droit à 1900 px (écart 0), aide contenue dans l'écran.

## 2026-12-18 (v0.11.0)

- **Taille de l'interface réglable** (demandé par l'utilisateur) : nouveau réglage « Taille du texte et des tableaux » dans le menu Apparence (85, 100, 115, 130 ou 150 %). La fenêtre ne change pas de taille : le texte, les champs, les tableaux, le tableau de bord, le menu de gauche et la fenêtre d'aide grossissent ou rétrécissent à l'intérieur (CSS `zoom`, variable `--ui-zoom`). Le menu de gauche s'élargit à moitié moins vite pour garder les noms lisibles. Raccourcis `Ctrl` + `+` / `-` / `0` (agrandir, réduire, revenir à 100 %). Choix mémorisé, avec les autres réglages d'apparence ; la barre du haut reste à taille fixe.
- Vérifié : nouvelle suite e2e `e2e_scale` (14 contrôles : cinq tailles, rapport de taille réel 1,5 et 0,85, fenêtre inchangée, pas de défilement horizontal à 150 %, persistance après rechargement, raccourcis et plafonds, tableaux de résultats plus hauts, fenêtre d'aide contenue dans l'écran). Non vérifié : rendu sous WebView2 (Windows) ; `zoom` y est pris en charge (moteur Chromium), mais je n'ai pu tester que WebKitGTK.

## 2026-12-18 (v0.10.0)

- **Tableau de bord de l'informaticien** (demandé par l'utilisateur) : l'application s'ouvre maintenant sur un tableau de bord en tuiles, au lieu de rouvrir le dernier outil. Contenu :
  - **État de la machine en direct** (relevé toutes les 2 s, en pause quand la fenêtre est cachée) : processeur (jauge + courbe des 2 dernières minutes), mémoire, débit réseau reçu / émis, durée d'activité, disques et place libre.
  - **Alertes** : disque ≥ 90 % (critique dès 97 %), mémoire ≥ 90 %, processeur saturé plusieurs relevés de suite, machine allumée depuis plus de 30 jours, mise à jour de Multitool disponible, et verdicts des outils lancés pendant la session (audit de sécurité avec points graves, certificat TLS non fiable, fichier analysé suspect). Chaque alerte renvoie vers l'outil concerné.
  - **Derniers résultats** de chaque outil lancé (clic : retour à l'outil et à son résultat) et **raccourcis** vers le premier outil de chaque famille. Sans résultat, un lien mène à « Informations sur ma connexion ».
  - Les états ne reposent jamais sur la couleur seule (texte « presque plein », badges, jauge hachurée en contraste élevé).
- **Mise en page des outils reprise** : fil d'Ariane « Tableau de bord / Famille », formulaire en carte comme les tuiles, entrée « Tableau de bord » en haut du menu (le logo y ramène aussi). Les 18 styles, le mode clair / sombre et le contraste élevé s'appliquent aux tuiles (toutes les couleurs passent par les variables).
- Nouvelle commande interne `machine_status` (`crates/utilities/src/status.rs`, `StatusMonitor`, via `sysinfo`) ; nouveau fichier `ui/js/dashboard.js`.
- **Téléchargeur de vidéo** : quand yt-dlp échoue avec « No video formats found » / « Unable to extract » (site qui a changé), l'erreur explique maintenant qu'il faut mettre yt-dlp à jour et comment (constat à partir d'une capture de l'utilisateur sous Windows).
- Captures d'aide (« ? ») refaites avec la nouvelle mise en page.
- Vérifié : nouvelle suite e2e du tableau de bord (27 contrôles : tuiles, relevés qui se renouvellent, liens, résultats, alerte d'audit, pas de défilement horizontal à 1320 / 1000 / 780 px), absence de débordement dans les 18 styles × 4 modes, et toutes les suites e2e existantes. **Non vérifié** : les relevés sous Windows / macOS (la bibliothèque `sysinfo` est la même, mais je n'ai pu l'exécuter que sous Linux ; ce bac à sable signale d'ailleurs ses disques virtuels presque pleins, ce qui a servi de test réel des alertes).

## 2026-12-18 (v0.9.0)

- **Aide intégrée à chaque outil** (demandé par l'utilisateur) : une icône « ? » à côté du titre de chaque outil ouvre une fenêtre devant le logiciel (apparition en fondu, fermeture par ×, Échap ou clic à côté ; le focus revient au bouton). Elle contient : à quoi sert l'outil, les étapes d'utilisation, un exemple (valeurs saisies + **capture réelle de l'application**) et des conseils. Contenu dans `ui/help/<id>.json` et `ui/help/img/<id>.png` pour les 31 outils. Le fondu est coupé si le système demande moins d'animations.
  - Les captures ont été prises dans l'application réelle (Linux, sans internet) avec des données de démonstration et de petits serveurs locaux (web, TLS, DNS) : les valeurs affichées (adresses, temps) sont donc illustratives. Whois / RDAP et Traducteur sont montrés sans résultat (internet requis). Le désinstalleur (Windows) est montré avec des programmes fictifs.
  - `src-tauri/tauri.conf.json` : la politique de sécurité (CSP) autorise `fetch` vers les fichiers de l'application (`connect-src 'self'`), nécessaire pour lire les fichiers d'aide.
  - Nouveau test `every_utility_has_help_and_screenshot` : un outil sans documentation ou sans capture fait échouer `cargo test`.
- **Ordre logique des outils** (demandé par l'utilisateur) : dans chaque catégorie, les outils suivent un ordre de travail (`UtilityInfo::order`, 500 par défaut) ; « Informations sur ma connexion » est le premier de la liste. Catégories : Réseau, Internet, Sécurité, Système, Fichiers, Texte. Réseau : connexion, DNS, latence, ping continu, traceroute, DHCP, scanner de réseau, ARP, fabricant MAC, ports, ports en écoute, requêtes DNS, Wake-on-LAN, capture, syslog, sous-réseaux, encodage.
- Vérifié : e2e de la fenêtre d'aide (ouverture, fondu, focus, fermeture ×/Échap/arrière-plan, aide complète pour les 30 outils présents sur Linux, lisibilité dans les 18 styles × contraste normal/élevé).

## 2026-12-15 (outillage, sans nouvelle version de l'application)

- **Installation Linux en une commande** (demandé par l'utilisateur) : dépôt APT signé publié sur GitHub Pages. `curl -fsSL https://lecyonm.github.io/multitool/install.sh | sudo sh` l'ajoute et installe Multitool ; ensuite `sudo apt install multitool` et `sudo apt update && sudo apt upgrade` pour les mises à jour. (Le nom APT est `multitool` en minuscules : APT distingue les majuscules, `Multitool` n'est pas possible.)
  - `scripts/build-apt-repo.sh` : construit le dépôt (`pool/`, `Packages`, `Release`, `InRelease`, `Release.gpg`, clé publique) avec `dpkg-scanpackages` et `gpg` ; `docs/apt/install.sh` : script d'installation.
  - `.github/workflows/build.yml` : nouvelle tâche `apt-repo` à chaque étiquette `v*` (six dernières versions), publication sur la branche `gh-pages`. Sans le secret `APT_GPG_PRIVATE_KEY`, elle avertit et ne publie rien.
  - Vérifié en local avec `apt` réel : dépôt construit avec une clé jetable, signature `InRelease` valide, `install.sh` exécuté (clé, source, `apt-get update`, installation, version candidate correcte), puis nettoyage. **Non vérifié** : la tâche CI elle-même, la publication GitHub Pages et le contenu du vrai paquet `.deb` de Tauri (nom `multitool` relevé dans la documentation d'installation, version 0.5.0). **Reste à faire par le propriétaire** (clé GPG, secret, activation de Pages) : voir [Installation](docs/installation.md#mise-en-service-du-dépôt-pour-le-mainteneur-une-seule-fois).

## 2026-12-16 (outillage)

- **Dépôt APT : échec de la tâche CI de la v0.8.4 diagnostiqué** : les compilations Windows, Linux et macOS étaient réussies ; seule la tâche « Dépôt APT » a échoué à l'import de la clé (`gpg: no valid OpenPGP data found`) : le secret `APT_GPG_PRIVATE_KEY` ne contenait pas une clé privée lisible (probablement un collage mal formé). La tâche accepte maintenant le bloc PGP complet **ou** une clé exportée en une ligne base64 (recommandé), et s'arrête avec un message explicite si le secret n'est pas une clé privée. Testé en local avec les deux formes et avec une clé publique (message d'erreur attendu).

## 2026-12-17 (outillage)

- **Dépôt APT en ligne** : le workflow « Dépôt APT » (lancé à la main) a réussi une fois le secret de clé corrigé ; la branche `gh-pages` contient le dépôt signé (`InRelease`, `Release.gpg`, `Packages`, `key.gpg`, `install.sh`) et les paquets des versions 0.6.2, 0.8.0, 0.8.1, 0.8.2 et 0.8.4. Le nom réel du paquet des `.deb` Tauri est confirmé : `multitool` (architecture amd64). Reste, côté propriétaire : activer GitHub Pages sur la branche `gh-pages`. L'accès au site `github.io` n'est pas possible depuis l'environnement de développement : l'installation réelle est à essayer sur une machine Ubuntu.

## 2026-12-16 (outillage, suite)

- **Dépôt APT séparé des compilations** : la v0.8.4.1 n'a pas publié le dépôt car le job macOS n'a jamais obtenu de serveur (« The job was not acquired by Runner of type hosted… capacity constraints », annulé après 15 min, deux fois), et la tâche APT attendait *toutes* les compilations. Elle est maintenant un workflow à part, `.github/workflows/apt.yml` : déclenché à la fin de « Compilation » sur une étiquette `v*` **ou à la main** (Actions > Dépôt APT > Run workflow), et il prend les `.deb` dans les versions GitHub (six dernières). Plus besoin de republier pour l'obtenir. Non vérifié : l'exécution sur GitHub (validité YAML seulement).

## 2026-12-14 (version 0.8.4)

- **Menu de gauche : titres des familles en anglais** (demandé par l'utilisateur) : Network, Files, Internet, Security, System, Text. Seul l'affichage du menu change ; l'en-tête de chaque outil, la recherche, les données et le reste de l'interface restent en français. Table de correspondance `NAV_TITLES` dans `ui/js/app.js` (une nouvelle famille s'affiche telle quelle tant qu'elle n'y figure pas).
- Vérifié : `e2e_disk` (contrôle des familles « Files / Network… » et absence de « Fichiers / Réseau » dans le menu), `e2e_design`. `e2e_full` échoue uniquement sur le scan d'un réseau privé inexistant, car le réseau de l'environnement de test accepte instantanément toute connexion : sans rapport avec ce changement.

## 2026-12-13 (version 0.8.3)

- **Ping continu : plus aucun décalage de l'interface** (signalé par l'utilisateur sur deux captures : les croix de l'historique qui s'allongent décalaient les colonnes). Le tableau prend la largeur de son contenu, **réserve d'avance la place des 30 marques de l'historique** et ses colonnes ne peuvent que s'élargir, jamais se rétrécir : un chiffre de plus (ex. 9 → 10 envois) ne bouge plus rien. La capture de paquets, dont le tableau garde la pleine largeur, n'est pas touchée.
- **Correction (même écran)** : les titres étaient décalés d'une colonne par rapport aux valeurs (chaque ligne commence par son numéro, sans titre). Ajout du titre « N° ».
- Vérifié : test unitaire (autant de titres que de cellules) ; essai de bout en bout `e2e_netpro` dans la vraie fenêtre : position de chaque colonne et hauteur du tableau identiques à 5 secondes d'intervalle, pendant que l'historique grandit ; `e2e_capture` inchangé ; `cargo fmt`, `cargo clippy` sans avertissement.

## 2026-12-13 (version 0.8.2)

- **Nettoyeur de fichiers temporaires : dossiers `temp`, `%TEMP%` et `Recent` pris en compte** (demandé par l'utilisateur). Windows : `%TEMP%` (et `%TMP%` s'il désigne un autre dossier), `C:\Windows\Temp` et le nouveau dossier **Éléments récents** (`%APPDATA%\Microsoft\Windows\Recent`, les raccourcis des fichiers récents ; vos fichiers d'origine ne sont pas touchés). Ces dossiers apparaissent **toujours** dans la liste, même quand rien n'est assez ancien (ligne à 0 fichier, non cochée, avec la raison) : on voit qu'ils ont été analysés. Cause probable de l'impression qu'ils étaient ignorés : une ligne sans fichier de plus de 24 h était masquée, et `Recent` n'existait pas. Linux : `/tmp` reçoit le même traitement.
- **Fenêtre d'avertissement à la suppression** : la confirmation affiche, dans un encadré « Attention à ces dossiers », l'avertissement propre à chaque dossier coché (`%TEMP%`, `Windows\Temp`, `Recent`, `/tmp`). Mécanisme générique : `SelectableRow.warning` / `Selection::push_warned` dans le noyau, disponible pour les autres outils.
- **Demande de droits administrateur avant l'analyse** : si le nettoyeur contient un dossier protégé (`Windows\Temp`) et que Multitool n'est pas lancé en administrateur, une fenêtre propose avant de scanner « Relancer en administrateur » (demande UAC de Windows, Multitool se rouvre élevé), « Continuer sans » (question non reposée pendant la session) ou « Annuler ». Mécanisme générique : `Utility::elevation_needed`, commandes `elevation_needed` et `relaunch_as_admin`, `multitool_core::is_elevated`. Sans les droits, la ligne indique « lancez Multitool en administrateur pour tout voir ».
- **Réglages d'apparence regroupés dans un seul menu discret** (demandé par l'utilisateur) : Mode, Style et Contraste élevé ne sont plus étalés dans la barre du haut mais derrière une seule icône « Apparence » (Échap ou un clic ailleurs referme le menu). Mêmes réglages, mêmes mémorisations.
- Vérifié : 6 nouveaux tests unitaires (dossiers toujours listés et avertissements, droits administrateur demandés seulement pour un dossier protégé, doublon `TEMP`/`TMP`, commande de relance) ; `cargo fmt`, `cargo clippy` sans avertissement ; essais de bout en bout `e2e_design` (menu : fermé au départ, ouverture, Échap, clic extérieur), `e2e_disk` (avertissement `/tmp` puis annulation sans rien supprimer), `e2e_full`, `e2e_translator`. **Non vérifié** : tout ce qui est propre à Windows (détection des droits via `net session`, demande UAC et relance de `Start-Process -Verb RunAs`, contenu réel de `Recent` et de `Windows\Temp`) : seule la commande construite est testée, pas son exécution.

## 2026-12-12 (version 0.8.1)

- **Mise à jour automatique** (demandée par l'utilisateur : « que le logiciel se ferme de lui-même et lance la mise à jour sans passer par la page web »). « Mettre à jour maintenant » télécharge l'installateur, **vérifie son empreinte SHA-256** (publiée par GitHub ; fichier modifié, corrompu ou incomplet = refusé et supprimé), lance l'installation, ferme Multitool puis le relance. Windows : installateur en mode passif ; Linux : seulement en AppImage (remplacement atomique du fichier puis relance) ; .deb, .rpm et macOS restent manuels (le bouton ouvre la page). En cas d'échec : message clair, ancienne version intacte, bouton de repli « Ouvrir la page de téléchargement ». Voir [Mises à jour](docs/installation.md#mises-à-jour) et [Vérification de version](docs/developpement.md#vérification-de-version-au-lancement). **La fonction n'existe qu'à partir de la 0.8.1** : une copie 0.8.0 ou plus ancienne ouvre encore la page, il faut installer la 0.8.1 à la main une fois.
- Vérifié : 7 nouveaux tests unitaires (empreinte, taille, nom de fichier, lien hors dépôt, remplacement de l'AppImage, commande Windows) et essai de bout en bout `e2e_autoupdate` dans la vraie fenêtre (Linux/AppImage, faux serveur de release) : empreinte fausse = rien installé et message ; empreinte juste = fichier remplacé, nouvelle version relancée, ancienne fermée. **Non vérifié** : tout le chemin Windows (lancement de l'installateur NSIS avec `/P /R /UPDATE`, relance à la fin, élévation éventuelle) : seule la commande construite est testée, pas son exécution sur un vrai Windows.

## 2026-12-12 (version 0.8.0)

- **Nouvel outil : Vérificateur de fichiers** (demandé par l'utilisateur : « on indique le chemin d'un fichier qu'on vient de télécharger ou de récupérer sur une clé, et on voudrait vérifier qu'il n'est pas piégé, par injection SQL ou autre, avant de l'ouvrir »). Analyse **locale** du contenu (choix de l'utilisateur : sans antivirus ni service externe, sans clé) : vrai type, double extension, programmes déguisés, macros Office, PDF avec JavaScript, scripts obfusqués, archives piégées, injections SQL, web shells, formules CSV, signature numérique, marque « téléchargé depuis Internet », EICAR. Verdict et note de risque, **jamais « sûr »**. Le fichier n'est jamais exécuté. Voir [Vérificateur de fichiers](docs/outils.md#vérificateur-de-fichiers). Le README passe à 31 outils. Dépendances : `goblin` (lecture des programmes), `zip`.
- **Audit de sécurité beaucoup plus poussé** (demandé par l'utilisateur ; quatre domaines choisis) : *persistance et programmes suspects*, *durcissement du système*, *comptes et secrets*, *réseau et exposition*, sous Windows et sous Linux. Plus de quarante contrôles ajoutés, chacun avec sa marche à suivre. Aucun secret n'est recopié dans le rapport. Voir [Audit de sécurité](docs/outils.md#audit-de-sécurité). Interne : le faux système de test connaît le dossier personnel et un second script PowerShell ; nouveaux fichiers `windows_deep.rs`, `linux_deep.rs`, `secrets.rs`, `network.rs`.
- Vérifié : 367 tests unitaires, `cargo fmt`, `cargo clippy` sans avertissement ; essai de bout en bout `e2e_filescan` dans la vraie fenêtre (douze fichiers d'essai, faux dossier personnel pour l'audit). **Non vérifié** : tout ce qui est propre à Windows (les deux scripts PowerShell de l'audit, Authenticode, `Zone.Identifier`) ; l'analyse des programmes Windows sur de vrais exécutables ; un fichier peut échapper à cette analyse (elle n'a pas de base de signatures).

## 2026-12-09 (version 0.7.0)

- **Six nouveaux outils**, qui terminent la demande « go pour toutes tes propositions » : **En-têtes HTTP et sécurité**, **Certificat TLS d'un serveur**, **Whois / RDAP**, **Détecteur de serveurs DHCP**, **Ping continu et route (MTR)** et **Récepteur syslog**. Voir [Outils web, certificats et réseau en direct](docs/outils.md#outils-web-certificats-et-réseau-en-direct). Le README passe à 30 outils. Vérifié par tests unitaires (faux serveurs sur la boucle locale, certificats générés) et par un essai de bout en bout dans la vraie fenêtre ; **non vérifié** : Windows et macOS pour DHCP, `ping` et `traceroute`, et le vrai service RDAP (voir la documentation).
- **Licence MIT** ajoutée (fichier `LICENSE`, mention dans le README).
- **Correction** : les champs de saisie sur plusieurs lignes (cibles du ping, texte du Traducteur, de la Boîte à outils d'encodage, adresses MAC) s'affichaient comme une ligne simple, car l'interface attendait `textarea` alors que le noyau envoie `text_area`. Ils s'affichent maintenant en zone de texte.
- **Correction (certificat TLS)** : quand un nom correspond à plusieurs adresses (IPv6 et IPv4, comme `localhost` sur certains systèmes), toutes sont essayées avant de renoncer ; la première seule suffisait à échouer si le serveur n'écoutait que sur l'autre.
- Interne : `traceroute::command_for` est partagé avec le ping continu ; dépendance de test `rcgen`.

## 2026-12-08 (version 0.6.2)

- **Menu des utilitaires par catégorie** : chaque catégorie est une liste déroulante (bouton avec `aria-expanded`), ouverte ou fermée indépendamment des autres, état mémorisé ; la recherche ouvre les catégories concernées.
- **Nouveau design et 18 styles au choix** (demandé par l'utilisateur) : menu « Style » en plus du « Mode » (automatique, clair, sombre). Chaque style a ses couleurs, sa police et son décor, en clair et en sombre, et **sa propre variante en contraste élevé** (décors coupés, police et accent du style conservés). Polices libres fournies avec l'application, aucune connexion requise. Les couples de couleurs sont contrôlés au contraste WCAG au moment de la génération (`css/designs.css` est généré). Vérifié : captures de chaque style (clair, sombre, contraste), nouvel essai de bout en bout `e2e_design` (catégories indépendantes, mémorisation, recherche, 18 styles, police chargée, contraste), toutes les autres suites de bout en bout adaptées au menu par catégorie.

## 2026-12-07 (six outils réseau, avant la version 0.7.0)

- Ajout, à la demande de l'utilisateur (« go pour toutes tes propositions ») : **Calculateur de sous-réseaux**, **Fabricant d'une adresse MAC**, **Requêtes DNS détaillées**, **Ports en écoute**, **Voisins réseau (ARP)** et **Boîte à outils d'encodage**. Voir [Outils réseau de l'informaticien](docs/outils.md#outils-réseau-de-linformaticien). Le README passe à 24 outils. Restent à faire dans la même demande : en-têtes HTTP, certificat TLS, Whois / RDAP, détecteur DHCP pirate, ping continu et syslog, puis la licence MIT.

## 2026-12-07 (version 0.6.1)

- **Capture de paquets : noms d'interfaces lisibles.** Sous Windows la liste affichait les identifiants de Npcap (`NPF_{…}`) et des descriptions de pilote (« Microsoft », « NdisWan Adapter »), sans rapport avec ce que montre `ncpa.cpl`. La liste affiche maintenant le **nom de la connexion tel qu'il apparaît dans `ncpa.cpl`** (« Wi-Fi », « Ethernet », « Tailscale »…), lu dans le registre Windows (repli : `Get-NetAdapter`), suivi de l'**adresse IPv4** de l'interface. L'interface qui sert à sortir sur internet est **présélectionnée et placée en tête** ; les interfaces internes sans nom (miniports WAN) et la boucle locale passent en fin de liste. Le nom lisible figure aussi dans la ligne d'état de la capture. Voir [Capture de paquets en direct](docs/outils.md#capture-de-paquets-en-direct). Vérifié : tests unitaires sur des sorties de `reg query` et de PowerShell écrites à la main, tri, présélection et lecture des adresses ; **non vérifié sur un vrai Windows** (le code qui lance `reg.exe` / PowerShell ne tourne que là).
- Interne : l'afficheur « en direct » est piloté par les capacités annoncées par chaque session (filtre, exports, synthèse, tableau à remplacer en bloc), pour accueillir d'autres outils en direct. Les boutons d'export s'appellent maintenant « Exporter .pcap » et « Exporter .csv ».

## 2026-12-07 (version 0.6.0)

- **Capture de paquets en direct** (demandée par l'utilisateur, « style Wireshark ») : écoute d'une interface, tableau en direct, **traduction de chaque paquet en français** (phrase d'explication, couches décodées, texte lisible, octets), filtre d'affichage, synthèse (conversations, noms vus), export `.pcap` et `.csv`. Voir [Capture de paquets en direct](docs/outils.md#capture-de-paquets-en-direct) et [Utilitaires en direct](docs/developpement.md#utilitaires-en-direct). Nouveau mécanisme générique d'utilitaire « en direct » dans le noyau (`LiveSession`, commandes `live_*`, `ui/js/live.js`). Bibliothèque de capture chargée à l'exécution (voir [Installation](docs/installation.md#capture-de-paquets-npcap-libpcap-et-droits)). 33 tests unitaires, une vraie capture sur `lo`, essai de bout en bout dans la vraie fenêtre, `.pcap` relu par `tcpdump`. **Non vérifié** : Windows (Npcap) et macOS ; pas de « suivre le flux » TCP ; pas de déchiffrement.
- **Vérification de version au lancement** (demandée par l'utilisateur) : bandeau qui propose de télécharger une version plus récente publiée sur GitHub. **Gratuit** (API publique, sans clé). Aucune installation automatique. Tant qu'aucune version n'est publiée sur GitHub, rien n'est proposé. Voir [Mises à jour](docs/installation.md#mises-à-jour) et [Vérification de version](docs/developpement.md#vérification-de-version-au-lancement). 5 tests unitaires et essai de bout en bout (nouvelle version, aucune publiée, déjà à jour). Numéro de version affiché dans la barre du haut.

## 2026-12-05 (README épuré)

- **README réduit à une page d'accueil** (logo, badges, deux captures de l'application, fonctionnalités, tableau des outils, installation, compilation, liens) sur le modèle des dépôts de référence (PowerToys, ripgrep) : le détail est déplacé, sans suppression, dans `docs/installation.md`, `docs/utilisation.md`, `docs/outils.md` et `docs/developpement.md` ; le journal passe dans `CHANGELOG.md`. Les réglages et la compilation de l'installateur Windows rejoignent le guide du développeur. Ajout des captures `docs/img/`. Règle de maintenance mise à jour (`CLAUDE.md` et guide du développeur).

## 2026-12-05 (réorganisation)

- **README réorganisé pour un lecteur qui arrive sur le dépôt** : présentation et logo, sommaire, [Les outils en un coup d'œil](README.md#les-outils) (tableaux par famille avec systèmes concernés), [Installation](docs/installation.md#installation) (Windows, Linux, macOS, avec où télécharger), [Utilisation](docs/utilisation.md#utilisation), [Détail des outils](docs/outils.md#détail-des-outils), puis tout ce qui concerne le code dans [Pour les développeurs](docs/developpement.md) (principe, structure, identifiants, ajout d'un utilitaire, compilation, CI, logo, tests), et le journal en dernier. Contenu conservé : seuls les titres, l'ordre, l'introduction et un tableau regroupé par famille ont changé ; « Installateur Windows » devient « Installer sur Windows » (avec l'avertissement SmartScreen), le nom de fichier de l'installateur n'est plus figé à 0.1.0. Liens internes vérifiés (66, aucun cassé).

## 2026-12-05

- **README : installation sur Linux et sur macOS** (jusqu'ici seul Windows était décrit). Deux nouvelles sections : formats `.deb`, `.rpm`, `.AppImage` avec commandes d'installation, de désinstallation et dépendances ; `.dmg` universel avec la procédure de premier lancement selon la version de macOS (Sonoma et avant, Sequoia et après, alternative en terminal) ; outils disponibles par système ; limites de vérification indiquées. Documentation seulement, aucun code modifié.

## 2026-12-04 (version 0.5.0)

- **Audit de sécurité** (demandé par l'utilisateur) : contrôle en lecture seule des réglages de la machine (Windows, Linux ; ports sur les trois systèmes) avec gravité et marche à suivre pour chaque point faible. Voir [Audit de sécurité](docs/outils.md#audit-de-sécurité). 16 tests unitaires sur faux système et essai de bout en bout.

## 2026-12-01 (version 0.4.0)

- **Six outils** (validés par l'utilisateur) : Vérificateur d'intégrité de fichier, Analyseur d'espace disque, Nettoyeur de fichiers temporaires, Détecteur de doublons, Fiche de la machine, Gestionnaire de démarrage. Voir [Outils disque](docs/outils.md#outils-disque) et [Fiche de la machine et gestionnaire de démarrage](docs/outils.md#fiche-de-la-machine-et-gestionnaire-de-démarrage). Nouveau type de champ `Field::file` (bouton « Parcourir… » pour un fichier). 12 tests ajoutés pour la fiche et le démarrage, plus ceux des outils disque ; essais de bout en bout dans l'application réelle.

## 2026-12-01

- **Cinq outils réseau** (version 0.3.0, validés par l'utilisateur) : Informations sur ma connexion, Test DNS, Test de latence et de débit, Traceroute, Wake-on-LAN. Voir [Outils de diagnostic réseau](docs/outils.md#outils-de-diagnostic-réseau). 19 tests unitaires et un essai de bout en bout dans l'application réelle (faux Pi-hole, serveur TCP et récepteur Wake-on-LAN locaux).

- **Désinstalleur de programmes** (version 0.2.0) : voir [Désinstalleur de programmes](docs/outils.md#désinstalleur-de-programmes) et [Tableau à cocher et actions](docs/developpement.md#tableau-à-cocher-et-actions). Nouveau mécanisme générique (`Selection`, `ResultAction`, `Utility::result_action`, commande `result_action`, boîte de confirmation intégrée, cases dessinées lisibles dans les 4 modes). Vérifié : 10 tests unitaires et de flux sur un faux système, et l'application réelle de bout en bout sur ce faux système (liste, annulation, désinstallation simulée, restes cochés ou non, suppression, sauvegarde du registre, voisins intacts, mémoire de session, contraste élevé). **Non vérifié** : le code Windows réel (registre, `cmd /C start /wait`), seulement compilé par GitHub.
- **Utilitaires validés par l'utilisateur** (à venir, un par un) : nettoyeur de fichiers temporaires, analyseur d'espace disque, détecteur de doublons, gestionnaire de démarrage, fiche de la machine, vérificateur d'intégrité de fichier.

- (Étape intermédiaire, remplacée par l'entrée ci-dessus) **Désinstalleur, socle** : le socle générique est posé dans le noyau (`Selection`, `SelectableRow`, `ResultAction`, `Utility::result_action`, commande `result_action`, export PDF du tableau sélectionnable) et les briques du futur utilitaire sont écrites dans `modules/program_uninstaller/` (dossier ignoré tant qu'il n'a pas de `mod.rs`). Rien n'est encore branché ni testé de bout en bout.
- **Correction** du bouton « Ajouter mes réseaux » : il n'ajoute plus un réseau qui ferait dépasser les 4096 machines par scan (cas révélé par la compilation GitHub).

## 2026-11-30 (version 0.1.3)

- **Mémoire de session et historique** : voir [Interface et modes d'affichage](docs/utilisation.md#interface-et-modes-daffichage). Les résultats et les saisies de chaque utilitaire sont conservés en mémoire quand on change d'onglet (10 exécutions par utilitaire, uniquement en mémoire de la fenêtre, effacés à la fermeture). Vérifié dans l'application réelle : résultat identique au retour, saisies conservées, scan lancé puis quitté retrouvé dans le bon onglet sans écraser l'autre, limite de 10, rien dans le stockage du disque, menu lisible en thème sombre.
- **Bouton « Ajouter mes réseaux »** dans le scanner de réseau : voir [Scanner de réseau](docs/outils.md#scanner-de-réseau-et-scanner-de-ports) et [Bouton à côté d'un champ](docs/developpement.md#bouton-à-côté-dun-champ) (mécanisme générique : `Field::with_action`, `Utility::field_action`, commande `field_action`). 5 tests unitaires (interfaces ignorées, doublons, réseau trop grand, conservation de la saisie, validité des cibles) + test dans l'application réelle.

## 2026-11-25

- **Exporter en PDF** (version 0.1.2) : voir [Exporter un résultat en PDF](docs/utilisation.md#exporter-un-résultat-en-pdf). Demandé parce que le texte copié puis collé dans une note ou un document s'alignait mal ; réclamé « directement », donc le PDF est écrit par l'application après une boîte « Enregistrer sous », avec repli sur l'impression pour les écritures que le moteur ne sait pas assembler. Nouveau crate `crates/export`. Vérifié : 5 tests du crate (dont la détection des écritures non gérées : l'arabe a des glyphes dans la police mais serait écrit faussement), PDF réels avec les données d'un scan de 11 machines et de 95 machines (3 pages), titre des métadonnées sans accent cassé, et l'application réelle de bout en bout (enregistrement, annulation, repli chinois, lisibilité du bouton dans les 4 modes d'affichage).

## 2026-11-24

- **Version 0.1.1** : toutes les compilations produisaient le même nom de fichier (`Multitool_0.1.0_x64-setup.exe`), ce qui rendait impossible de savoir si l'on avait installé la dernière. Le numéro de version est relevé à chaque changement visible ; le nom du fichier (`Multitool_0.1.1_x64-setup.exe`) indique la version. Le numéro s'affiche aussi dans « Applications installées » de Windows.
- **Utilitaires de texte supprimés** à la demande de l'utilisateur : « Statistiques de texte » et « Convertisseur de casse » (ajoutés au départ comme simples exemples) sont retirés complètement (code, tests, documentation). Nouvelle règle dans `CLAUDE.md` : **demander l'avis de l'utilisateur avant d'ajouter tout utilitaire**.
- **Traducteur** (catégorie Texte) : voir [Traducteur](docs/outils.md#traducteur). 65 langues, détection automatique de la langue d'origine, découpage des longs textes avec barre de progression, quota et pannes expliqués en français. Testé contre un faux service MyMemory local (accents, émojis, caractères spéciaux, textes longs, quota, panne, service injoignable).
- **Récupération de l'installateur simplifiée** : le zip de l'artefact `multitool-windows` contenait le `.exe` au fond de sous-dossiers (`release/bundle/nsis/`), difficile à trouver. Le workflow copie maintenant les installateurs dans un dossier à plat : le `.exe` est à la racine du zip.
- **Test complet dans l'application réelle** (pilotée par WebDriver, 5 utilitaires, 4 modes d'affichage) : environ 85 contrôles, tous réussis après les corrections ci-dessous. Couvre la liste et la recherche, les deux scanners (réseau local, plage, adresse publique refusée, saisies invalides, barre de progression qui avance sans reculer, bannière lue, 65 535 ports en 0,4 s en local), le téléchargeur de vidéo (23 contrôles, fichier identique à la source) et le contraste mesuré du tableau dans les 4 modes.
- **Corrigé** : (1) en mode contraste élevé, le bouton « Contraste élevé » devenait illisible quand la souris le survolait (fond écrasé par le survol générique des boutons, texte de la même couleur) ; (2) après un tableau de résultats suivi d'une erreur, la mise en page « tableau pleine largeur » restait active ; (3) le scanner de réseau affiche maintenant un avertissement quand presque toutes les adresses semblent répondre sans aucun ping (un pare-feu ou un proxy répond alors à la place des machines : constaté sur le poste de test, où un réseau inexistant paraissait entièrement actif). 88 tests, clippy et mise en forme propres.

## 2026-11-23

- **Scanner de réseau et scanner de ports** (catégorie Réseau, dossier `network_tools/`) : voir [Scanner de réseau et scanner de ports](docs/outils.md#scanner-de-réseau-et-scanner-de-ports). Le noyau gagne `Grid` / `Output::with_grid` (tableau à colonnes) et l'interface l'affiche en pleine largeur, focalisable au clavier, copiable vers un tableur ; vérifié dans les quatre modes d'affichage (une première version coupait les colonnes dans le panneau étroit : le tableau passe maintenant sous le formulaire). Vérifié : 87 tests, clippy et mise en forme propres. Le `ping` n'existe pas sur le poste de développement : le chemin « ping » n'a pas été essayé en réel, la détection par TCP et ARP l'a été.
- **Logo et installateur Windows** : 12 logos dessinés (SVG, PNG et planche de présentation, retouchés après contrôle visuel, lisibilité vérifiée à 64, 32 et 16 px). Le **n° 9 « outils croisés »** est retenu et appliqué : icônes Windows, macOS et Linux (`icon.ico` de 16 à 256 px), coin haut gauche de l'interface, bandeaux de l'assistant d'installation. `npm run logo` change de logo en une commande (essayé : passage au n° 5 puis retour, icônes strictement identiques) ; `src-tauri/app-icon.png`, l'ancienne source d'icône, est supprimé.
- **Installateur** : NSIS configuré en français, installation sans droits administrateur, bandeaux au logo ; le workflow ne produit plus que le `-setup.exe` pour Windows (plus de `.msi` ni de `multitool.exe` seul) et le joint à une version GitHub quand on publie une étiquette `vX.Y.Z`. Vérifié : configuration acceptée par Tauri (une clé inconnue est refusée, donc les clés utilisées sont valides), workflow YAML valide, 54 tests, clippy propre, test complet dans l'application réelle (23 contrôles).
- **Compilation Windows vérifiée** : le projet est sur GitHub (`LecyonM/multitool`) ; la compilation Windows (installateur NSIS `-setup.exe`, 2,7 Mo) et la compilation Linux ont réussi sur GitHub Actions, tests inclus. Récupération de l'installateur : onglet *Actions* du dépôt, exécution la plus récente, artefact `multitool-windows` ; ou, plus simple, publier une version `v0.1.0` (page *Releases* du dépôt) : le workflow y joint le `.exe`. Non essayé : lancement de l'installateur sur un vrai Windows.

## 2026-11-22

- **Téléchargeur de vidéo** (catégorie Internet) : liens directs téléchargés par Multitool, pages de sites vidéo confiées à yt-dlp s'il est installé ; fichier `.part` renommé à la fin, aucun écrasement, noms sûrs, dossier créé au besoin. Vérifié dans l'application réelle (pilotage par WebDriver, serveur local volontairement lent : la barre avance par étapes sans jamais reculer, fichier identique à la source au SHA-256) et avec le vrai yt-dlp sur une page contenant une vidéo. Correction trouvée à ce contrôle : un lien introuvable (404/410) était renvoyé vers yt-dlp avec un message anglais brut, ou suggérait d'installer yt-dlp ; il affiche maintenant « Lien introuvable » en français.
- **Barre d'avancement** : le noyau gagne `ProgressUpdate` et `run_with_progress` (facultatif : les utilitaires existants n'ont pas changé), la commande `run_utility` envoie la progression à l'interface par un canal, et l'afficheur montre pourcentage, barre et message, avec une barre sans pourcentage quand la durée est inconnue. Vérifiée dans les quatre modes d'affichage.
- **Champ dossier** : nouveau type `Field::folder` avec bouton « Parcourir… » (plugin de dialogue Tauri), dossier Téléchargements par défaut, dernier dossier mémorisé par utilitaire.
- **README** : rédaction initiale (principe, structure, guide d'ajout d'un utilitaire, thèmes, compilation) et ajout de `CLAUDE.md` pour rappeler la règle de mise à jour.
- **Compilation multiplateforme** : workflow GitHub Actions en matrice (Windows, Linux, macOS) précédé d'une étape de tests ; jeu d'icônes généré depuis `src-tauri/app-icon.png` ; scripts `npm run dev / build / test`.
- **Interface graphique** : liste d'utilitaires avec recherche, formulaires générés depuis les déclarations Rust, afficheur de résultat avec copie, thèmes clair / sombre / automatique, mode contraste élevé combinable (4 combinaisons), accessibilité clavier et lecteurs d'écran. Correction d'un défaut d'affichage repéré au contrôle visuel : le bouton « Copier le résultat » restait visible en cas d'erreur.
- **Utilitaires d'exemple** : « Statistiques de texte » et « Convertisseur de casse ». Correction du comptage des mots : un signe de ponctuation isolé (« ? », « ! ») n'est plus compté comme un mot.
- **Architecture** : espace de travail Rust en trois crates (`core`, `utilities`, `src-tauri`), contrat `Utility`, registre, découverte automatique des modules par `build.rs` (vérifiée avec un module temporaire, fichier et dossier).
