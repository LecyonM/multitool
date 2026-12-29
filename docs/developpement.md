# Guide du développeur

Retour à l'[accueil](../README.md).

> **Règle de maintenance** : à chaque nouvelle tâche ou modification du code, ajouter une entrée datée (la plus récente en premier)
> dans le [journal des modifications](../CHANGELOG.md) et corriger les pages concernées : [README](../README.md) (tableau des outils),
> [outils](outils.md), [installation](installation.md), [utilisation](utilisation.md) et ce guide.

**Sommaire**

- [Principe](#principe)
- [Structure du projet](#structure-du-projet)
- [Liste des identifiants des utilitaires](#liste-des-identifiants-des-utilitaires)
- [Ajouter un utilitaire](#ajouter-un-utilitaire)
- [Compiler et lancer](#compiler-et-lancer)
- [Compilation Windows / Linux / macOS](#compilation-windows--linux--macos)
- [Installateur Windows](#installateur-windows)
- [Logo](#logo)
- [Tests](#tests)

## Principe

Chaque utilitaire est un fichier Rust indépendant qui **déclare** :

1. ses informations (nom, description, catégorie) ;
2. ses champs de saisie (texte, nombre, liste de choix, case à cocher, dossier) ;
3. ce qu'il fait quand on clique sur « Exécuter » ; s'il est long, il peut aussi signaler son **avancement**
   et l'interface affiche alors une barre de progression.

L'interface graphique n'est pas écrite à la main pour chaque utilitaire : elle se construit toute seule
à partir de ces déclarations. Ajouter un utilitaire ne demande donc **ni modification de l'interface,
ni modification de la configuration de compilation**. Il suffit de déposer un fichier.

```
 ┌─────────────────────────┐   déclare champs + logique
 │ crates/utilities/       │◄───────────────────────────  un fichier par utilitaire
 │   src/modules/*.rs      │
 └───────────┬─────────────┘
             │ découverts automatiquement à la compilation (build.rs)
 ┌───────────▼─────────────┐
 │ crates/core             │  contrat `Utility` + registre `Registry`
 └───────────┬─────────────┘
             │ commandes `list_utilities` et `run_utility` (+ canal de progression)
 ┌───────────▼─────────────┐        ┌────────────────────────────┐
 │ src-tauri               │◄──────►│ ui/  (HTML, CSS, JS)       │
 │ fenêtre + commandes     │  IPC   │ formulaires générés        │
 └─────────────────────────┘        └────────────────────────────┘
```

## Structure du projet

```
multitool/
├── Cargo.toml                  Espace de travail Rust (5 crates)
├── package.json                Outil de compilation Tauri (npm run dev / build)
├── crates/
│   ├── core/                   Contrat des utilitaires et registre (sans interface) ; `process.rs` : `hidden_command` / `command_text`,
│   │                           à utiliser pour lancer toute commande système (pas de console qui clignote sous Windows) ;
│   │                           `watch.rs` : moteur des surveillances (règles, relevés, alertes, fichier), sans interface ni horloge
│   ├── cli/                    `multitool-cli` : tous les outils en ligne de commande (list, info, run ; text, json, csv) ; `execute` est testé avec des flux injectés
│   ├── export/                 Export d'un résultat en PDF (police DejaVu intégrée, voir plus bas)
│   └── utilities/
│       ├── build.rs            Découverte automatique des modules
│       ├── src/util.rs         Petites fonctions partagées entre modules (`hex`)
│       └── src/modules/        ← un fichier (ou un dossier) par utilitaire
│           ├── video_downloader/   Exemple d'utilitaire en plusieurs fichiers
│           ├── disk_tools/         Empreintes, espace disque, fichiers temporaires, doublons (parcours sûr commun)
│           ├── startup_manager/    Programmes lancés au démarrage (Linux : .desktop ; Windows : registre) ; boot.rs : impact au démarrage
│           ├── bandwidth_by_app/   Bande passante par application : mod.rs (capture bornée, relevés de la table, rapport, carte), attribution.rs (paquet → programme, comptage, rattachement tardif)
│           ├── packet_capture/     Capture de paquets en direct : libpcap/Npcap (chargé à l'exécution), décodage, traduction, filtre, mémoire, session, flux TCP (`flow.rs`), anomalies (`anomalies.rs`)
│           ├── security_audit/     Audit de sécurité (lecture seule) : windows / linux (bases), windows_deep / linux_deep (avancés), secrets, network, ports, faux système de test
│           ├── file_scanner/       Vérificateur de fichiers : kinds (vrai type, nom), binary (PE/ELF), content (scripts, SQL, PDF, OLE…), archive (ZIP, Office), folder (dossier entier), rules (règles YARA simplifiées, empreintes connues)
│           ├── machine_info/       Fiche de la machine : mod.rs (système, mémoire, disques), health.rs (S.M.A.R.T.), updates.rs (mises à jour en attente)
│           ├── ping_monitor/       Ping continu : mod.rs (mesures, tableau, détail), alerts.rs (seuils, hors ligne, journal), sla.rs (disponibilité mensuelle et fichier)
│           ├── syslog_receiver/    Récepteur syslog : mod.rs (réception UDP/TCP, filtre, synthèse), alerts.rs (règles d'alerte, journal qui tourne)
│           ├── ip_geolocation/     Géolocalisation d'une adresse IP : mod.rs (une adresse, carte), batch.rs (mode par lot : extraction des adresses d'un journal, 4 requêtes à la fois), signals.rs (type de réseau, Tor, listes noires DNS, deuxième source)
│           ├── tls_cert/           Certificat TLS d'un serveur : mod.rs (lecture de la chaîne), probe.rs (sondage des versions et des suites, `ClientHello` écrits à la main)
│           ├── snmp_client/        Client SNMP (lecture seule, v1/v2c) : mod.rs (fiche, interfaces, parcours, lecture), ber.rs (encodage des messages), session.rs (UDP, tentatives, walk, faux agent d'essai), mib.rs (noms et lecture des valeurs)
│           ├── service_discovery/  Découverte d'appareils (mDNS / UPnP) : mod.rs (assemblage, tableau), dns.rs (messages mDNS), mdns.rs (types, instances, compléments), ssdp.rs (`M-SEARCH`, fiches XML), net.rs (prises UDP par carte), names.rs (libellés français)
│           ├── mail_tester/        Testeur de messagerie : mod.rs (DNS du domaine, MTA-STS, assemblage et rapport), smtp.rs (dialogue SMTP, STARTTLS, TLS direct, faux serveur d'essai), judge.rs (règles de jugement, sans réseau)
│           ├── http_headers/       En-têtes HTTP et sécurité : mod.rs (redirections, audit, note), preload.rs (conditions du préchargement HSTS, état sur hstspreload.org)
│           └── program_uninstaller/ Désinstalleur (Windows) : liste, restes, suppression, rarement utilisés (usage.rs), point de restauration, faux système de test
├── src-tauri/                  Application de bureau (fenêtre, commandes, dialogue de choix de dossier, icônes)
│   ├── src/update.rs           Vérification de la dernière version publiée sur GitHub
│   ├── src/portable.rs         Mode portable : détection de `portable.txt`, dossier `Multitool-data`, variable `MULTITOOL_DATA_DIR`
│   ├── src/monitor.rs          Surveillances en arrière-plan : tâche de fond, notifications, icône de la zone de notification, commandes `watch_*`
│   ├── src/elevate.rs         Relance en administrateur (demande UAC sous Windows)
│   ├── tauri.conf.json         Nom, fenêtre, sécurité, formats d'installeurs
│   ├── capabilities/           Permissions de la fenêtre
│   ├── icons/                  Icônes générées depuis le logo (Windows, macOS, Linux)
│   └── installer/              Bandeaux de l'assistant d'installation Windows
├── ui/                         Interface graphique (aucune étape de build)
│   ├── help/                   Aide « ? » : <id>.json (français), en/<id>.json (anglais) + shot/<id>.json et shot/en/<id>.json (captures redessinées, française et anglaise) pour chaque outil
│   ├── js/dashboard.js         Tableau de bord d'accueil (tuiles, alertes, personnalisation : ordre et tuiles masquées dans `localStorage`) ; les relevés viennent de la commande `machine_status`
│   ├── js/history.js           Historique des résultats (en clair, chiffré par mot de passe ou désactivé) et comparaison de deux relevés (`MultitoolHistory`)
│   ├── js/watch.js             Vue « Surveillances » et boîte « Surveiller… » (`MultitoolWatch`) ; configurée par `app.js`
│   ├── js/profiles.js          Favoris et profils de réglages par outil (stockage local ; jamais de champ secret)
│   ├── tests/                  Essais de l'interface avec Node (`npm run test:ui`, lancés par GitHub sur les trois systèmes) : historique, langue, recherche par intention, captures des aides
│   ├── js/treemap.js           Carte en rectangles (`MultitoolTreemap.build`) : disposition « squarified » et dessin, utilisée pour `output.treemap`
│   ├── js/geomap.js            Carte du monde (`MultitoolGeoMap.build`) : zoom, glisser, épingle, trajet, villes et noms de pays (placement sans recouvrement, taille constante à l'écran), relief fin par tuiles
│   ├── js/geomap-data.js       Fond mondial 1:50 m (terres, frontières), toujours chargé
│   ├── js/geomap-places.js     7 342 villes et 242 noms de pays, en français (généré)
│   ├── js/geomap-detail.js     Relief 1:10 m par tuiles de 10° (terres, côtes, frontières, régions), 4,5 Mo, chargé au premier zoom rapproché (généré)
│   ├── js/shot.js              Captures des aides (`MultitoolShot`), redessinées avec le style et le thème choisis ; fabrication : `scripts/help-shot.js`, essais : `tests/shot.test.mjs`
│   ├── js/intents.js           Recherche par intention (`MultitoolIntents`) : vocabulaire et score, communs à la recherche et à la palette ; essais dans `tests/intents.test.mjs`
│   ├── js/palette.js           Palette de commandes (Ctrl+Maj+P) : outils et actions ; configurée par `app.js` (`MultitoolPalette.configure`)
│   ├── index.html
│   ├── css/style.css           Structure et thèmes de base (clair / sombre / contraste élevé)
│   ├── css/designs.css         Les 18 styles (généré, ne pas modifier à la main)
│   ├── css/fonts.css, fonts/   Polices libres (OFL) fournies avec l'application
│   ├── img/logo.svg            Logo affiché en haut à gauche
│   └── js/                     app.js (interface), live.js (vue en direct), menu.js (menu « Exporter »), theme.js (thèmes)
├── docs/                       Documentation détaillée (installation, utilisation, outils, développement)
├── logos/                      12 propositions de logo (SVG et PNG) ; le n° 9 est utilisé
├── scripts/                    set-logo.mjs (changer de logo), installer-images.py (bandeaux), build-geomap-data.py (données de la carte)
├── .github/workflows/build.yml Compilation Windows, Linux et macOS
├── .github/workflows/apt.yml  Dépôt APT (`sudo apt install multitool`), indépendant des compilations
├── scripts/build-apt-repo.sh   Construit et signe le dépôt APT
├── docs/apt/install.sh        Script d'installation publié sur GitHub Pages
├── CHANGELOG.md                Journal des modifications
└── CLAUDE.md                   Rappel de la règle de mise à jour du README
```

## Liste des identifiants des utilitaires

| Identifiant | Nom | Catégorie | Rôle |
|---|---|---|---|
| `video_downloader` | Téléchargeur de vidéo | Internet | Télécharge une ou plusieurs vidéos depuis des liens, avec barre d'avancement, file d'attente et reprise (voir ci-dessous) |
| `network_scanner` | Scanner de réseau | Réseau | Liste les machines allumées d'un réseau (`192.168.1.0/24`), avec nom et adresse MAC |
| `port_scanner` | Scanner de ports | Réseau | Teste les ports TCP d'une machine (de quelques ports aux 65 535) et liste les ports ouverts |
| `connection_info` | Informations sur ma connexion | Réseau | Cartes réseau, passerelle, serveurs DNS, adresse publique ; type de NAT (STUN), MTU du chemin |
| `full_report` | Rapport complet de diagnostic | Réseau | Appelle 9 autres utilitaires (réglages légers) et réunit récapitulatif + détail ; une section en échec n'arrête pas les autres |
| `wifi_analyzer` | Analyseur Wi-Fi | Réseau | `nmcli` (Linux), `netsh wlan` (Windows), `airport` (macOS ancien) ; analyse indépendante du système |
| `leak_test` | Test de fuite DNS et IP | Internet | Résolveur vu d'internet via `whoami.akamai.net`, localisé par `ipwho.is` ; verdict séparé de la collecte |
| `process_monitor` | Moniteur de processus | Système | `sysinfo` : deux relevés à 1 s d'écart pour le processeur, regroupement par nom, lecture seule |
| `performance_monitor` | Moniteur de performances | Système | Outil en direct (`.live()`, `start_live`) : dossier `performance_monitor/` : `probe.rs` (trait `Probe` ; `SysProbe` lit `sysinfo` : processeur, mémoire, disques, cartes ; `merge_disks` et `sorted_nets` filtrent, regroupent et trient), `model.rs` (historique de 600 mesures au moins par courbe, selon la durée choisie ; pourcentages et débits tirés de compteurs cumulés ; la première lecture ne sert que de point de départ), `view.rs` et `detail.rs` (tableau, courbe, détail d'une ligne, export CSV), `alarm.rs` (seuils ; journal partagé avec `ping_monitor/alerts.rs`), `session.rs` (fil de mesure et `LiveSession`), `scripted.rs` (relevés écrits d'avance : tests, et démonstration `MULTITOOL_PERF_FIXTURE` avec `uninstaller-fixture`), `tests.rs` |
| `event_viewer` | Journaux d'événements | Système | PowerShell (`Get-WinEvent`) sous Windows, `journalctl -o json` sous Linux, absent sous macOS ; analyseurs testés sur des exemples, fichier d'essai via `MULTITOOL_EVENTS_JOURNAL` |
| `link_analyzer` | Analyseur de liens et de courriels | Sécurité | Dossier `link_analyzer/` : `url_check.rs` (analyse d'un lien, crate `idna` pour le punycode), `mail_check.rs` (en-têtes), `brands.rs` (marques et domaines officiels) ; aucun accès réseau |
| `pwned_password` | Mot de passe compromis | Sécurité | Empreinte SHA-1, k-anonymat (5 caractères envoyés) ; premier champ `FieldKind::Secret` (masqué, jamais mémorisé) |
| `folder_compare` | Comparateur de dossiers | Fichiers | Parcours sûr (`walk.rs`), comparaison octet par octet, lecture seule |
| `bulk_rename` | Renommage en masse | Fichiers | Aperçu puis action `rename` (sélection), jamais d'écrasement |
| `secure_eraser` | Effaceur sécurisé de fichiers | Fichiers | Aperçu puis action `erase` (bouton rouge `danger`, confirmation) ; `getrandom` pour l'écrasement ; garde-fous dans `guard` (racine, système, dossier personnel, liens) |
| `folder_tidy` | Rangement de dossier | Fichiers | Aperçu puis actions `tidy` et `undo` (le contexte de la sélection transporte le plan, puis la liste des déplacements à annuler) ; heure locale via `jiff` (`tz-system`) ; réutilise `list_files` de `bulk_rename` |
| `zip_archive` | Archives zip | Fichiers | Dossier `zip_archive/` : `mod.rs` (champs, trois modes, aperçus à cocher, actions `extract` et `create` ; le contexte transporte l'archive, la destination et sa taille revérifiée au clic), `archive.rs` (lecture sans décompresser par `by_index_raw`, `safe_relative` : règles de chemins, extraction protégée, `ensure_space`), `create.rs` (parcours déterministe sans suivre les liens, écriture dans `.part` puis renommage), `tests.rs` (archives piégées fabriquées à la main) ; crate `zip` (Stored et Deflate seulement, pas de mot de passe), dates via `jiff` |
| `file_metadata` | Métadonnées des fichiers | Fichiers | Dossier `file_metadata/` : `mod.rs` (champs, vues, actions `details` et `clean`), `scan.rs` (reconnaissance du format par le contenu, liste d'un dossier), `cleaning.rs` (copie nettoyée + vérification, noms libres), un fichier par format : `tiff.rs` (EXIF/GPS), `xmp.rs` (XMP, IPTC), `xmlflat.rs`, `jpeg.rs`, `png.rs`, `webp.rs`, `pdf.rs` (effacement sur place), `office.rs` (Office, OpenDocument), `images.rs` (aiguillage des images), `model.rs`, `tests.rs` ; dépendances `flate2` et `crc32fast` |
| `image_batch` | Images en lot | Fichiers | Dossier `image_batch/` : `mod.rs` (champs, contexte transporté au clic, action `convert`), `codec.rs` (en-têtes sans décoder, redressement EXIF, réduction par moyenne de blocs puis Lanczos, écriture JPEG/PNG/WebP, profil ICC), `plan.rs` (réglages, tailles cibles, liste d'un dossier, noms des copies), `convert.rs` (traitement d'une image, écriture dans `.part`, relecture), `view.rs` (aperçu : mesure sur quelques images puis estimation), `tests.rs` ; `jpeg-encoder` (le décodeur reste `jpeg-decoder`, `image` sans JPEG) ; `util::free_name` et `util::part_path` partagés avec `file_metadata`. Le champ du format de sortie s'appelle `output_format` car la ligne de commande réserve `--format` |
| `log_analyzer` | Analyseur de journaux | Texte | Dossier `log_analyzer/` : `mod.rs` (champs, validation, bornes des réglages), `reader.rs` (lecture ligne par ligne, gzip reconnu par ses octets, lignes bornées à 64 Kio, avancement), `counter.rs` (compteur et table à taille bornée, classement stable), `timefmt.rs` (dates Apache/nginx, calendrier sans bibliothèque), `web.rs` (lecture d'une ligne common/combined, sondes, statistiques), `ssh.rs` (lignes `sshd`, statistiques par adresse et par nom), `analysis.rs` (reconnaissance du type, boucle de lecture), `view.rs` (récapitulatif et tableau unique « Section, Élément, Nombre, Détail »), `tests.rs` ; aucune dépendance nouvelle (`flate2` déjà présent) |
| `cert_tools` | Outils de certificats | Texte | Dossier `cert_tools/` : `mod.rs` (champs, modes, validation avant toute écriture), `names.rs` (noms de domaine, jokers, adresses IP, noms internationalisés, nom de fichier sûr), `make.rs` (certificat auto-signé et demande CSR avec `rcgen`, numéro de série aléatoire, écriture sans remplacer, clé en 600), `read.rs` (PEM et DER, description, vérification des signatures, remarques), `view.rs` (tableau « Bloc, Propriété, Valeur » et compte rendu d'une création), `fixtures.rs` (certificats d'essai sans clé privée, tests seulement), `tests.rs` ; dépendances : `rcgen` (devenue normale), `time`, `x509-parser` avec `verify` |
| `scheduled_tasks` | Tâches planifiées | Système | Dossier `scheduled_tasks/` : `mod.rs` (champs, collecte, boutons, `.watchable()` car l'exécution seule ne modifie rien ; avec la fonctionnalité `uninstaller-fixture`, la variable `MULTITOOL_TASKS_FIXTURE` désigne un dossier qui joue le rôle de la racine du système), `host.rs` (trait `Host` : fichiers, dossiers, droits, commandes ; vrai système, dossier simulé, faux système des tests), `task.rs` (`Task`, `Source`, `Inventory`), `cmdline.rs` (mots, sous-commandes, programmes réellement lancés derrière `sh -c`, `cmd /c`, `powershell -File`…), `cron.rs`, `systemd.rs`, `winsched.rs` (script PowerShell et lecture du XML du Planificateur), `launchd.rs` et `plist.rs` (macOS ; lecteur de `.plist` borné, car celui de la bibliothèque `plist` fait déborder la pile sur un fichier piégé), `suspicion.rs` (règles de repérage, tâches intégrées), `change.rs` (désactiver, réactiver, supprimer, restaurer ; `Handle` retrouve la tâche), `backup.rs` (sauvegardes des tâches supprimées), `simulated.rs` (`crontab` et `systemctl` simulés), `view.rs` (résumé et tableau à cocher), `tests.rs`, `tests_launchd.rs`, `tests_change.rs` (les essais `a_real_…` créent une vraie tâche : seulement avec `MULTITOOL_REAL_TASKS=1`, sur les machines jetables de GitHub) |
| `folder_watch` | Surveillance d'un dossier | Fichiers | Dossier `folder_watch/` : `mod.rs` (champs, comparaison sans effet de bord donc `.watchable()`, action `save` dont le contexte est le formulaire), `scan.rs` (relevé itératif sans suivre les liens, noms ignorés non parcourus, SHA-256 avec avancement), `reference.rs` (JSON versionné, écriture atomique, refus d'écraser un autre fichier), `diff.rs` (comparaison, déplacements par empreinte), `tests.rs` ; dossier de données via `util::data_dir` |
| `format_converter` | Convertisseur de formats | Texte | Dossier `format_converter/` : `mod.rs` (détection, valeur intermédiaire `serde_norway::Value` qui garde l'ordre des clés, JSON/YAML, remarques), `csv.rs` (RFC 4180 écrit à la main), `xml.rs` (lecture `quick-xml`, écriture à la main) ; `Output::with_copy` (texte du bouton « Copier ») |
| `qr_generator` | Générateur de QR codes | Texte | Crate `qrcode` ; `Output::with_matrix` (image en modules noirs/blancs dessinée par l'interface, export SVG, demi-blocs dans la CLI) ; relecture par `rqrr` dans les tests |
| `qr_reader` | Lecteur de QR codes | Texte | Dossier `qr_reader/` : `mod.rs` (champs, résultat pour un ou plusieurs codes, analyse des liens par `link_analyzer::url_check`), `pixels.rs` (lecture PNG/JPEG/GIF/BMP/WebP en niveaux de gris, quatre essais : normal, inversé, réduit, agrandi ; crate `rqrr`, plantage éventuel capté par `catch_unwind`), `payload.rs` (explication du contenu : Wi-Fi, e-mail, SMS, GPS, vCard, MECARD, événement, `otpauth`, virement EPC avec contrôle d'IBAN) ; secrets masqués sauf case « Afficher les secrets » |
| `text_diff` | Comparateur de textes | Texte | Plus longue sous-suite commune (programmation dynamique), contexte de 2 lignes, 4 000 lignes au plus |
| `regex_tester` | Testeur d'expressions régulières | Texte | Crate `regex` (sans références arrière ni lookaround, temps garanti) ; correspondances, groupes, remplacement |
| `ntp_test` | Test de l'heure (NTP) | Réseau | Client SNTP écrit à la main (UDP 123), écart = ((T2−T1)+(T3−T4))/2, 4 serveurs publics en parallèle |
| `network_diagnosis` | Diagnostic réseau en un clic | Réseau | Enchaîne carte, passerelle, DNS, internet, web et qualité, puis conclut |
| `dns_test` | Test DNS | Réseau | Compare réponse et vitesse de plusieurs serveurs DNS (détecte un blocage Pi-hole) |
| `latency_test` | Test de latence et de débit | Réseau | Latence TCP (min, moyenne, max, instabilité, pertes), débits descendant et montant avec 1 à 8 flux en parallèle (dossier `latency/` : `mod.rs` latence, `speed.rs` débits) ; adresses de mesure remplaçables par `MULTITOOL_SPEED_DOWN`, `MULTITOOL_SPEED_UP`, `MULTITOOL_SPEED_PROBE` |
| `traceroute` | Traceroute | Réseau | Chemin jusqu'à un site, saut par saut |
| `wake_on_lan` | Wake-on-LAN | Réseau | Allume un PC du réseau avec son adresse MAC |
| `program_uninstaller` | Désinstalleur de programmes | Système | Désinstalle un programme puis cherche et supprime ses restes (Windows uniquement, voir ci-dessous) |
| `machine_info` | Fiche de la machine | Système | Système, processeur, mémoire, disques et place libre, températures ; santé des disques (`smartctl`, `Get-PhysicalDisk`, `diskutil`) et mises à jour en attente (`apt`, `dnf`, Windows Update, `softwareupdate`) en option |
| `startup_manager` | Gestionnaire de démarrage | Système | Désactive / réactive les programmes lancés à l'ouverture de session (Windows et Linux) |
| `subnet_calc` | Calculateur de sous-réseaux | Réseau | Calcul IPv4 / IPv6 et découpage |
| `mac_vendor` | Fabricant d'une adresse MAC | Réseau | Base IEEE embarquée (`oui-data`) ; `vendor_of` est réutilisé par `arp_neighbors` |
| `dns_lookup` | Requêtes DNS détaillées | Réseau | Client DNS UDP/TCP écrit à la main, comparaison de serveurs |
| `hosts_editor` | Éditeur du fichier hosts | Réseau | Sélection + actions `add`/`disable`/`enable`/`delete`, copies de sécurité, empreinte anti-modification concurrente ; chemin forçable par `MULTITOOL_HOSTS_FILE` |
| `listening_ports` | Ports en écoute | Réseau | `/proc`, `netstat -ano`, `lsof` |
| `internet_port_check` | Port ouvert depuis Internet | Réseau | `POST` JSON vers portchecker.io (`ureq`, adresse remplaçable par `MULTITOOL_PORTCHECK_URL`), adresse publique par ipify (`MULTITOOL_PUBLIC_IP_URL`), croisement avec `listening_ports::read_sockets` ; adresses non publiques refusées, 20 ports au plus |
| `arp_neighbors` | Voisins réseau (ARP) | Réseau | Table ARP + fabricant + doublons |
| `encoding_toolbox` | Boîte à outils d'encodage | Réseau | Empreintes, Base64, JWT (signature HS/RS/PS/ES/EdDSA), clé SSH, dates Unix, fuseaux horaires (`jiff`, base IANA intégrée), mots de passe et force d'un mot de passe |
| `http_headers` | En-têtes HTTP et sécurité | Internet | Redirections pas à pas (ureq), audit des en-têtes de sécurité et des cookies, préchargement HSTS (API `hstspreload.org`, adresse remplaçable pour les essais) |
| `snmp_client` | Client SNMP | Réseau | SNMP v1/v2c en lecture seule, BER écrit à la main (`GET`, `GETNEXT`, `GETBULK`), noms de MIB-II, interfaces, Host Resources et Printer-MIB |
| `service_discovery` | Découverte d'appareils (mDNS / UPnP) | Réseau | mDNS (RFC 6762, réponses directes) et SSDP en multicast sur chaque carte (`socket2`), messages DNS lus à la main, fiches UPnP limitées à l'émetteur local (`ureq`) |
| `mail_tester` | Testeur de messagerie | Réseau | Client SMTP écrit à la main (EHLO, STARTTLS, TLS direct) sur le vérificateur de `tls_cert` ; contrôles DNS de `dns_lookup` ; politique MTA-STS par `ureq` |
| `tls_cert` | Certificat TLS d'un serveur | Sécurité | rustls (vérificateur qui enregistre le verdict sans refuser) + x509-parser ; sondage des suites par `ClientHello` écrits à la main (`probe.rs`) |
| `whois_rdap` | Whois / RDAP | Internet | RDAP via `rdap.org`, réponses JSON résumées en français |
| `ip_geolocation` | Géolocalisation d'une adresse IP | Internet | `ipwho.is` (HTTPS, JSON), refuse les adresses non publiques, nom de site résolu en local ; mode par lot (extraction des adresses d'un texte, 40 au plus, arrêt si le service limite le débit) ; adresse du service remplaçable par `MULTITOOL_GEO_URL` pour les essais ; `signals.rs` : type de réseau (hébergeur / VPN d'après le nom), sortie Tor, listes noires DNS (via `dns_lookup::exchange`) et deuxième source `ipinfo.io` (`MULTITOOL_TOR_URL`, `MULTITOOL_GEO2_URL`, `MULTITOOL_DNSBL_SERVER`) |
| `dhcp_check` | Détecteur de serveurs DHCP | Réseau | DISCOVER en diffusion (port 68), jamais de REQUEST |
| `ping_monitor` | Ping continu et route (MTR) | Réseau | En direct, tableau remplacé en bloc ; TCP, `ping` ou traceroute + ping ; alertes, courbe de latence, SLA mensuel |
| `syslog_receiver` | Récepteur syslog | Réseau | En direct, UDP + TCP, RFC 3164 / 5424 |
| `packet_capture` | Capture de paquets en direct | Réseau | Écoute une interface comme Wireshark, traduit chaque paquet en français, filtre, synthèse, export .pcap / .csv (voir ci-dessous) |
| `bandwidth_by_app` | Bande passante par application | Réseau | Capture de quelques secondes (réutilise `packet_capture::pcap` et `flow::datagram`), paquets rattachés aux programmes par la table des connexions de « Ports en écoute » |
| `security_audit` | Audit de sécurité | Sécurité | Contrôle pare-feu, antivirus, chiffrement, persistance, durcissement, comptes et secrets, exposition réseau… et explique comment corriger (lecture seule) |
| `file_scanner` | Vérificateur de fichiers | Sécurité | Analyse locale d'un fichier ou d'un dossier entier avant ouverture : vrai type, double extension, macros, scripts, injections SQL, archives, signature, règles personnalisées au format YARA simplifié, empreintes connues (jamais exécuté) |
| `file_hash` | Vérificateur d'intégrité de fichier | Fichiers | SHA-256, SHA-1, MD5 d'un fichier, comparés à l'empreinte publiée |
| `disk_usage` | Analyseur d'espace disque | Fichiers | Ce qui occupe la place dans un dossier, du plus gros au plus petit |
| `temp_cleaner` | Nettoyeur de fichiers temporaires | Fichiers | Liste et supprime caches et fichiers temporaires anciens |
| `duplicates` | Détecteur de doublons | Fichiers | Trouve les fichiers identiques (SHA-256) ou les images semblables (`image_hash.rs` : empreinte dHash, JPEG lu à taille réduite avec `jpeg-decoder`, autres formats avec `image`) et supprime les copies en trop |
| `translator` | Traducteur | Texte | Traduit un texte, un fichier ou un dossier (.txt, .md, .srt, .vtt) entre plus de 60 langues, avec mémoire de traduction locale (internet requis) |

**Règle de travail** : aucun utilitaire n'est ajouté sans l'accord préalable de l'utilisateur (voir `CLAUDE.md`).

## Ajouter un utilitaire

1. Créer `crates/utilities/src/modules/mon_utilitaire.rs`
   (lettres minuscules, chiffres et `_` ; un nom qui commence par `_` est ignoré).
2. Y écrire le contenu ci-dessous.
3. Compiler : l'utilitaire apparaît dans la liste, dans sa catégorie.

```rust
use multitool_core::{Field, Input, Output, Registry, Utility, UtilityError, UtilityInfo};

struct Doubleur;

impl Utility for Doubleur {
    fn info(&self) -> UtilityInfo {
        // identifiant unique, nom affiché, description, catégorie (regroupement dans la liste)
        UtilityInfo::new("doubleur", "Doubleur", "Multiplie un nombre par deux.", "Calcul")
    }

    fn fields(&self) -> Vec<Field> {
        vec![Field::number("n", "Nombre")]
    }

    fn run(&self, input: &Input) -> Result<Output, UtilityError> {
        let n = input
            .number("n")
            .ok_or_else(|| UtilityError::InvalidInput("Saisissez un nombre.".into()))?;
        Ok(Output::table(vec![("Résultat", (n * 2.0).to_string())]))
    }
}

pub fn register(registry: &mut Registry) {
    registry.register(Box::new(Doubleur));
}
```

4. Ajouter sa **place** dans la catégorie avec `.order(n)` (ex. `UtilityInfo::new(…).order(25)` ; 500 par défaut, tri : catégorie, `order`, nom).
   Un outil **en lecture seule** (qui ne modifie rien et dont les champs ne sont jamais confidentiels) déclare aussi `.watchable()` : il reçoit alors le bouton « Surveiller… » des [surveillances](#surveillances-en-arrière-plan). Le test `watchable_utilities_are_read_only_and_not_live` refuse un outil surveillable qui serait en direct ou qui aurait un champ `Secret` (les réglages d'une surveillance sont gardés dans un fichier).
5. Écrire son **aide** (obligatoire, `cargo test` échoue sinon) : `ui/help/<id>.json`, sa version anglaise `ui/help/en/<id>.json` (même structure) et une capture dans chaque langue, `ui/help/shot/<id>.json` et `ui/help/shot/en/<id>.json` (voir ci-dessous).

```json
{
  "intro": "À quoi sert l'outil.",
  "steps": ["Première étape.", "Deuxième étape."],
  "example": { "title": "Exemple : …", "values": { "<id du champ>": "valeur" }, "caption": "Ce que montre la capture." },
  "tips": ["Conseil ou limite."]
}
```

Les clés de `values` sont des identifiants de champs (affichés avec leur libellé). 

**Captures des aides** : ce ne sont pas des photos mais la page de l'outil, figée après l'exemple et redessinée par `ui/js/shot.js` avec le style, le thème et le contraste choisis. Une seule capture par langue suffit donc pour les 18 styles, en clair, en sombre et en contraste élevé. Pour en fabriquer une :

1. Lancer l'application de développement, ouvrir l'outil et lancer l'exemple de la fiche. Agrandir la fenêtre en hauteur pour que tout le résultat soit visible.
2. Ouvrir les outils de développement de la fenêtre, y coller `scripts/help-shot.js`, puis `copy(JSON.stringify(helpShot()))`.
3. Enregistrer le texte dans `ui/help/shot/<id>.json`.
4. Passer l'interface en anglais, recommencer avec l'exemple de la fiche anglaise (données de démonstration anglaises elles aussi) et enregistrer dans `ui/help/shot/en/<id>.json`.
5. Lancer `npm run test:ui`.

Un changement de mise en page (`style.css`) s'applique tout seul aux captures ; seul un changement de la structure d'une page demande de les refaire. Le cadre où elles sont dessinées n'exécute aucun script, et `shot.js` n'accepte que des balises et des attributs connus, jamais d'adresse extérieure. Vérifier qu'aucune donnée personnelle n'apparaît dans l'exemple.

6. Écrire ses **textes en français et en anglais** (voir [Traduire un texte](#traduire-un-texte-français--anglais)) : le test `english_descriptors_contain_no_french` échoue si une lettre accentuée reste dans la version anglaise.

Un fichier peut enregistrer plusieurs utilitaires (plusieurs appels à `registry.register`).
Un utilitaire plus gros peut vivre dans un dossier `modules/mon_utilitaire/mod.rs`.

### Types de champs

| Constructeur | Composant affiché | Lecture dans `run` |
|---|---|---|
| `Field::text(id, libellé)` | Ligne de texte | `input.string("id")` |
| `Field::textarea(id, libellé)` | Zone de texte multiligne | `input.string("id")` |
| `Field::number(id, libellé)` | Nombre (`.range(min, max)` pour borner) | `input.number("id")` |
| `Field::select(id, libellé, &[(valeur, texte)])` | Liste de choix | `input.string("id")` |
| `Field::checkbox(id, libellé)` | Case à cocher | `input.bool("id")` |
| `Field::folder(id, libellé)` | Dossier : saisie + bouton « Parcourir… » (Téléchargements par défaut) | `input.string("id")` |
| `Field::file(id, libellé)` | Fichier : saisie + bouton « Parcourir… » (choix d'un fichier) | `input.string("id")` |

Options chaînables : `.placeholder("…")`, `.default_value(json!(…))`, `.optional()`, `.advanced()` (range un réglage secondaire dans le bloc repliable « options facultatives » ; un test refuse qu'un champ obligatoire, un fichier ou un dossier le soit).

### Bouton à côté d'un champ

`Field::text(…).with_action("id_action", "Libellé du bouton")` affiche un bouton à côté du champ. Au clic, l'interface appelle
la méthode `field_action(&self, action, input)` de l'utilitaire (avec les valeurs actuelles du formulaire) et remplace la valeur du
champ par `ActionOutcome { value, message }` ; le message s'affiche sous le champ et est annoncé aux lecteurs d'écran.
Exemple : « Ajouter mes réseaux » du scanner de réseau.

### Tableau à cocher et actions

`Output::default().with_selection(selection)` affiche un tableau dont on coche des lignes, avec des boutons (`ResultAction`).
`Selection::new("Titre", &["Col A", "Col B"])`, `selection.push(clé, cellules, coché)`, `selection.actions = vec![
ResultAction::new("id", "Libellé").selecting(1, Some(1)).confirm("Question ({n} éléments) ?").danger()]`.
Au clic, l'interface appelle `Utility::result_action(action, clés_cochées, contexte, saisies, progression)` qui renvoie un nouveau
résultat. `selection.context` est un texte libre renvoyé tel quel (ex. le programme concerné). Les boutons se désactivent hors des
bornes `min`/`max`, l'état des cases est gardé avec la mémoire de session, et la boîte de confirmation est intégrée à l'interface
(accessible, focus sur « Annuler »). Le contenu du tableau part aussi dans l'export PDF et la copie.
`selection.push_warned(clé, cellules, coché, "avertissement")` ajoute à une ligne un avertissement rappelé, dans un encadré, par la boîte de
confirmation quand la ligne est cochée (ex. dossiers sensibles du nettoyeur).

### Demander les droits administrateur avant l'exécution

`Utility::elevation_needed(&Input) -> Option<String>` renvoie la raison pour laquelle l'utilitaire voudrait les droits administrateur
(utiliser `multitool_core::is_elevated()` pour ne rien demander s'ils sont déjà acquis). Avant de lancer l'exécution, l'interface affiche alors
une fenêtre « Relancer en administrateur » (commande `relaunch_as_admin`, demande UAC sous Windows) / « Continuer sans » / « Annuler ».
Exemple : `temp_cleaner` (dossier `Windows\Temp`).

### Types de résultats

- `Output::text("…")` : texte affiché dans l'afficheur (police à chasse fixe).
- `output.with_copy("…")` : texte que le bouton « Copier le résultat » place dans le presse-papiers à la place de tout le résultat (utile quand le résultat est un contenu à réutiliser, comme dans « Convertisseur de formats »).
- `output.with_download("Exporter en XML Nmap", "xml", "Fichier XML au format Nmap", contenu)` : fichier que l'utilisateur peut enregistrer tel quel. L'interface ajoute un bouton portant ce libellé à côté des exports PDF, CSV et JSON ; il ouvre « Enregistrer sous » avec l'extension donnée (voir « Scanner de ports »).
- `Output::table(vec![("libellé", "valeur"), …])` : lignes libellé / valeur.
- `Grid::new(&["Colonne A", "Colonne B"])` puis `grid.push(vec![…])` et `output.with_grid(grid)` : tableau à colonnes (liste de machines, de ports…). Les lignes restent toujours rectangulaires. Se combine avec `Output::table(…)` et `.with_text(…)`.
- `output.with_treemap(Treemap { caption, groups, action, nodes })` : carte en rectangles (voir « Analyseur d'espace disque »). `nodes` est un arbre de `TreemapNode { label, size, group, detail, key, children }` ; `size` (octets) donne la surface, `group` est l'indice dans `groups` (légende et couleur), `detail` est le texte complet de l'infobulle et du libellé pour lecteur d'écran (calculé côté Rust), `key` non vide rend le rectangle cliquable : le clic lance l'action `action` de `output.selection` sur cette clé, comme une ligne cochée du tableau.
- En cas de problème de saisie : `Err(UtilityError::InvalidInput("message clair"))`. Le message est affiché tel quel.

Les utilitaires s'exécutent hors du thread de l'interface : un calcul long ne fige pas la fenêtre.

### Utilitaires en direct

Un utilitaire qui produit un flux continu (capture réseau, journal…) déclare `.live(LiveWords::new(…))` dans ses informations (les mots de ses boutons et annonces, en français et en anglais) et implémente
`Utility::start_live`, qui renvoie une `LiveSession` (`crates/core/src/live.rs`). Principe : **interrogation par l'interface** (pas de
messages poussés), pour que rien ne se perde quand l'écran n'est pas affiché.

- `LiveSession::poll(cursor, filter)` renvoie les lignes nouvelles depuis le curseur (la première cellule d'une ligne est son identifiant), l'état
  (`running`, texte de statut) ; `detail(id)` le détail d'une ligne (phrase d'explication, sections, octets) ; `summary(filter)` un `Output` ordinaire ;
  `export(format, filter, chemin)`, `clear()`, `stop()`.
- Les sessions vivent dans l'état de l'application (`AppState.live`) ; commandes `live_start`, `live_poll`, `live_detail`, `live_summary`,
  `live_export`, `live_clear`, `live_stop`, `live_close`. `ui/js/live.js` interroge toutes les ~250 ms tant que la vue est affichée.
- Le formulaire de l'utilitaire reste celui des champs habituels ; `run` n'est jamais appelé (il renvoie une erreur explicative).
- Réglages de l'afficheur propres à une session : `LiveFeatures.select_first` ouvre le détail de la première ligne dès qu'il y a des lignes (le détail porte la courbe, comme dans le moniteur de performances) ; `LiveChart.ceiling` fixe le sommet de l'axe vertical (100 pour un pourcentage, sinon l'interface prend un chiffre rond au-dessus de la plus grande valeur) et `LiveChart.since` remplace le texte « il y a N mesures » sous l'extrémité gauche de la courbe. La légende de la courbe ne décrit que ce qui est dessiné (mesures perdues, seuil).

La **capture de paquets** (`packet_capture/`) : `pcap.rs` charge libpcap / `wpcap.dll` / `libpcap.A.dylib` à l'exécution avec `libloading`
(aucun SDK nécessaire pour compiler ; la licence de Npcap interdit de l'embarquer) et lit en mode non bloquant (sinon la lecture ne rend pas la main
sur un réseau calme) ; `dissect.rs` et `apps.rs` décodent couche par couche et produisent la phrase d'explication ; `filter.rs` est l'analyseur du filtre
d'affichage ; `store.rs` garde 30 000 paquets bruts + un résumé léger (le détail est recalculé à la demande) ; `session.rs` est le fil de lecture.
Le décodage ne doit jamais faire planter (paquets tronqués, longueurs fausses) : voir le test `broken_packets_never_panic`.

### Mode portable

`src-tauri/src/portable.rs`, appelé en tout premier dans `main()` (`portable::activate()`, avant tout fil d'exécution car elle écrit une variable d'environnement).

- **Détection** : un fichier `portable.txt` dans le dossier du programme (`current_exe()` ; sous Linux en AppImage, le dossier du fichier `.AppImage` désigné par la variable `APPIMAGE`, car l'exécutable lui-même est monté dans un dossier temporaire). Un *dossier* nommé `portable.txt` ne compte pas.
- **Données** : `<dossier du programme>/Multitool-data/`. Si ce dossier ne peut pas être créé, l'application reste en mode habituel (message sur la sortie d'erreur).
- **Fenêtre** : le stockage local de l'interface (réglages, historique, favoris…) vit dans le profil du WebView. Pour qu'il aille dans `Multitool-data/webview`, la fenêtre n'est plus créée par la configuration (`"create": false` dans `tauri.conf.json`) mais dans `setup` : `WebviewWindowBuilder::from_config(…)` reprend exactement la configuration de la fenêtre `main`, puis `.data_directory(…)` en mode portable. **Toute modification de la fenêtre se fait donc toujours dans `tauri.conf.json`**.
- **Outils** : `MULTITOOL_DATA_DIR` reçoit le dossier de données. Deux outils écrivent des fichiers de données : la mémoire de traduction (`translator/memory.rs::default_dir`, ordre : `MULTITOOL_TM_DIR` des essais, puis `MULTITOOL_DATA_DIR`, puis le dossier habituel) et « Surveillance d'un dossier » (`folder-references/` ; les deux passent par `util::data_dir_from`). Un futur outil qui garde des données doit lire ce dossier de la même façon.
- **Interface** : la commande `portable_data_dir` renvoie le dossier (ou rien) ; `app.js` affiche le badge `#portable-badge`.
- **Mise à jour** : `update::can_install_by_itself` refuse l'installateur Windows en mode portable (une seconde copie serait installée ailleurs).
- **Archive** : le workflow `build.yml` produit `Multitool_<version>_x64-portable.zip` (Windows) = `Multitool.exe` + `portable.txt`.
- **Essais** : tests unitaires de la détection et de l'ordre des dossiers ; essai de bout en bout avec `tauri-driver` : copie de l'exécutable (lien dur) dans un dossier vide avec `portable.txt`, vérification que le stockage local et la mémoire de traduction atterrissent dans `Multitool-data` et que le profil habituel n'est pas touché, que les données survivent à un second lancement, qu'elles ne fuient pas vers le mode habituel, et que le retour au mode habituel fonctionne quand le dossier de données est impossible.

### Historique des résultats (en clair, chiffré, désactivé)

`ui/js/history.js` garde les 5 derniers relevés de chaque outil dans `localStorage` (`multitool.hist.<id>`), selon le mode choisi (`multitool.histmode` : `plain` par défaut, `encrypted` ou `off`). Les réglages sont **hors** du préfixe `multitool.hist.` pour ne jamais être pris pour l'identifiant d'un outil.

- **API** : `load` et `save` restent **synchrones** (l'interface les appelle partout) ; en mode chiffré, les relevés déchiffrés sont dans un cache en mémoire rempli par `unlock(motDePasse)` et les écritures chiffrées se font ensuite l'une après l'autre en arrière-plan. `status()` donne `{ mode, locked, canEncrypt, minPassword }` ; `setMode(mode, motDePasse)`, `changePassword(ancien, nouveau)` et `clear()` sont asynchrones. Les erreurs sont des `Error` dont le message est un code (`wrong-password`, `short-password`, `locked`, `unsupported`) que `app.js` traduit (`historyProblem`).
- **Chiffrement** (WebCrypto, aucune bibliothèque) : AES-GCM 256, clé dérivée par PBKDF2-SHA-256 (600 000 itérations, sel de 16 octets), IV aléatoire de 12 octets par écriture, **données associées** `list:<id>` (un texte chiffré glissé dans la place d'un autre outil est refusé) et `check` pour la vérification du mot de passe. Format stocké : `enc1:<iv>:<données>` en base64 ; `multitool.histcrypto` contient la version, les itérations, le sel et la vérification (`enc1:…` d'un texte connu). Un relevé altéré est ignoré sans gêner les autres.
- **Verrouillé** (mode chiffré, mot de passe non saisi) : `load` ne rend rien, `save` n'écrit rien et ne touche pas aux données chiffrées. Quitter le mode chiffré ou changer de mode demande le déverrouillage ; seul `clear()` (« mot de passe oublié ») passe outre, en effaçant tout et en revenant au mode par défaut.
- **Manque de place** : les relevés les plus anciens sont abandonnés (en clair comme chiffré) ; le relevé reste dans l'historique de la session.
- **Interface** : `app.js` demande le mot de passe avant que le premier outil ne relise ses résultats (`unlockHistory({ atLaunch: true })`) ; boîtes `passwordDialog` ; rubrique « Historique des résultats » du menu « Apparence et historique ». Les outils déjà ouverts reprennent leurs relevés après un déverrouillage tardif (`reloadSessionHistories`) et oublient les relevés restaurés après un effacement (`forgetRestoredHistory`).
- **Essais** : `npm run test:ui` (Node ≥ 22, WebCrypto et faux `localStorage`) ; la CI les exécute sur les trois systèmes. Essai de bout en bout dans la vraie fenêtre avec `tauri-driver` : `crypto.subtle` disponible (`tauri://localhost` est un contexte sécurisé), passage au chiffrement avec mots de passe trop court / différents, relevé existant chiffré et plus aucun texte lisible, relance et déverrouillage (mauvais puis bon mot de passe), annulation du retour en clair, changement de mot de passe, « continuer sans l'historique » sans écriture, déverrouillage tardif, retour en clair, mode désactivé, effacement, mot de passe oublié.
- **Limite** : non vérifié sous WebView2 (Windows) ni WKWebView (macOS) ; si `crypto.subtle` manquait, l'option « chiffré » est grisée et le mode en clair continue de fonctionner.

### Surveillances en arrière-plan

Trois couches, de la plus testable à la moins testable :

- **Moteur** (`crates/core/src/watch.rs`, sans interface ni horloge : l'heure est passée en argument) :
  - `Snapshot::take(&Result<Output, String>, mot)` réduit un résultat à des empreintes (FNV-1a 64 bits) : une par ligne du tableau (clé = première colonne si elle est unique, sinon la ligne entière, jusqu'à 5 000 lignes ; deux lignes identiques deviennent « x » et « x #2 »), une par valeur de la synthèse (`Output.table`), la présence du mot-clé, l'échec éventuel. `evaluate(règle, avant, après)` rend le message d'alerte (en français, 3 noms au plus puis « et N autres ») ou rien ; un échec ou un rétablissement n'est signalé qu'**une fois**.
  - `Rule` = `Rows`, `Values`, `Failure`, `Keyword(mot)` (sérialisé `{"kind":"rows"}`, `{"kind":"keyword","word":"…"}`).
  - `Store` (version 1) : surveillances, alertes (50 au plus), réglage `background`. `load` met de côté un fichier illisible ou d'une version inconnue (`.corrupt`) ; `save` est atomique (fichier temporaire puis renommage). `add` borne le nombre (20), l'intervalle (1 minute à 7 jours) et exige un mot pour la règle « mot » ; `set_enabled(true)` efface la référence ; `due(maintenant, secondes par minute)` donne les surveillances à relancer ; `record(id, maintenant, résultat)` enregistre l'exécution (la première est la **référence**, sans alerte) et rend l'alerte éventuelle.
- **Tâche de fond** (`src-tauri/src/monitor.rs`) : un fil réveillé toutes les quelques secondes (ou par `wake` à chaque changement) lance les surveillances dues avec le même `Registry` que l'interface, dans un `catch_unwind` (un outil qui plante ne tue pas la tâche). Il écrit `surveillances.json` (`MULTITOOL_DATA_DIR` ou le dossier de données de l'application), émet `watch-update` et `watch-alert` vers la fenêtre et envoie une notification du système quand la fenêtre n'est pas visible **et** au premier plan. Commandes : `watch_list`, `watch_add`, `watch_remove`, `watch_enable`, `watch_run_now`, `watch_clear_alerts`, `watch_set_background`.
- **Icône et fermeture** : `TrayIconBuilder` (identifiant `main`, fonctionnalité `tray-icon` de Tauri) ; `hide_on_close` n'est vrai que si le réglage est actif, qu'au moins une surveillance tourne **et** que l'icône existe (sinon l'application deviendrait introuvable) ; `main.rs` empêche alors la fermeture et cache la fenêtre (`explain_hidden` envoie une notification la première fois). Sous Linux, `tray_library_available()` vérifie par `libloading` que `libayatana-appindicator3` (ou `libappindicator3`) se charge avant de créer l'icône : son absence ferait **paniquer** le programme. Au lancement, si l'icône ne peut pas être créée, le réglage repasse à « non ».
- **Une seule instance** : `tauri-plugin-single-instance` (verrou D-Bus sous Linux, mutex nommé sous Windows) renvoie un second lancement vers la première instance, dont la fenêtre se rouvre (`monitor::show_window`). Il n'est **pas** enregistré en mode portable. La relance en administrateur (`elevate.rs`) passe `--relaunched` : la nouvelle instance attend 2 secondes que l'ancienne se ferme avant de prendre le verrou, sans quoi elle se prendrait pour un doublon.
- **Interface** (`ui/js/watch.js`) : `MultitoolWatch.configure({ invoke, listen, announce, notify, confirm })` ; vue `#watch-view`, boîte d'ajout, pastille `#watch-count` ; `app.js` ajoute le bouton « Surveiller… » (`#watch-add`, caché si l'outil n'est pas `watchable`) et propose la règle « lignes » si le dernier résultat a un tableau, « valeurs » sinon. La palette de commandes a l'action « Surveillances ».
- **Essais** : 16 tests unitaires du moteur (règles, clés de lignes, échec/rétablissement, mot-clé, bornes, fichier corrompu, écriture atomique, `due`, `record`, limite d'alertes) ; test de cohérence des outils `watchable` ; essai de bout en bout dans la vraie fenêtre (`tauri-driver`, `MULTITOOL_DATA_DIR` temporaire, `MULTITOOL_WATCH_MINUTE=3` pour qu'une « minute » dure 3 secondes, variable honorée **seulement** dans les compilations `uninstaller-fixture`) : bouton absent sur un outil non surveillable, ajout depuis « Ports en écoute », référence, alerte « ligne apparue » quand un port s'ouvre puis « ligne disparue » quand il se ferme, pause (rien ne tourne) et reprise, échec d'un outil signalé, rechargement après relance, suppression, case « arrière-plan ». Essai de la **seconde instance** (sous `dbus-run-session`) : le second lancement se termine tout de suite et laisse le premier ouvert.
- **Limites** : non vérifié sous Windows (icône de la zone de notification, notifications, mutex d'instance unique) ni macOS ; la notification du système suit les réglages du bureau (mode « ne pas déranger »).

#### Nettoyage planifié (A13)

Greffé sur la même tâche de fond, sans planificateur du système :

- **Moteur** (`watch.rs`) : `Store.cleanup: Option<Cleanup>` (`enabled`, `every_minutes` de 60 à 43 200, `older_than_hours` de 1 à 720, `next_run`, `last_run`, `last_ok`, `last_message` ; champ `#[serde(default)]` : un ancien fichier se relit). `set_cleanup` valide les bornes et, à l'activation ou au changement de réglage, programme **un intervalle complet plus tard** (jamais tout de suite ; réenregistrer les mêmes réglages ne repousse rien) ; `cleanup_due(maintenant)`, `record_cleanup`/`record_manual_cleanup` (gardent le message et programment le suivant), `add_alert` (alerte libre : `watch` vide), `busy()` = surveillance active **ou** nettoyage activé (sert à `hide_on_close` et au menu de l'icône).
- **Tâche de fond** (`monitor.rs`) : à chaque tour, `run_cleanup_if_due` appelle `Registry::result_action("temp_cleaner", "clean_scheduled", …)` dans un `catch_unwind`, avec un verrou `cleaning` (un seul nettoyage à la fois, planifié ou manuel). Le message vient du tableau « Fichiers supprimés » / « Espace libéré » ; une alerte n'est ajoutée que si des fichiers ont été supprimés ou en cas d'échec. Commandes : `watch_set_cleanup`, `watch_cleanup_preview` (action `preview_scheduled`), `watch_cleanup_now` (fil séparé, l'interface suit par `watch_list` → `cleanup`, `cleaning`).
- **Outil** (`disk_tools/temp_cleaner.rs`) : `Location.scheduled` (vrai pour les emplacements cochés d'office, faux pour `manual_only()`, c'est-à-dire « Éléments récents ») ; actions `preview_scheduled` et `clean_scheduled` (ne prennent **aucune clé** du client : la liste vient de `scheduled_keys()`, donc la liste fermée de l'outil, jamais de la saisie). Dans une compilation `uninstaller-fixture`, `MULTITOOL_FIXTURE_TEMP=<dossier>` remplace tous les emplacements par ce seul dossier d'essai.
- **Interface** (`watch.js`) : rubrique `#watch-clean-title` (`#cleanup-enabled`, `#cleanup-every`, `#cleanup-age`, `#cleanup-state`, `#cleanup-preview`, `#cleanup-now`) ; les choix en cours sont gardés quand la vue se redessine ; confirmation à l'activation (liste des dossiers via le paramètre `warnings` de `confirmDialog`), au raccourcissement du délai et avant « Nettoyer maintenant ».
- **Essais** : 2 tests du moteur (bornes, échéance, rafraîchissement sans décalage, désactivation, ancien format ; alertes libres bornées), 1 test de l'outil (le nettoyage planifié ne vide que les emplacements planifiés), essai de bout en bout dans la vraie fenêtre avec `MULTITOOL_FIXTURE_TEMP` (dossier d'essai avec fichiers vieillis par `os.utime`) et `MULTITOOL_WATCH_MINUTE=1` (60 minutes = 60 secondes) : aperçu sans suppression, activation refusée puis acceptée, rien supprimé à l'activation, « Nettoyer maintenant » (fichiers anciens supprimés, récents épargnés, alerte), raccourcissement confirmé ou annulé, **nettoyage planifié réel** (supprime à l'échéance, silencieux quand il n'y a rien), désactivation (plus rien ne tourne), réglages relus après relance. **À retenir pour tout essai qui ouvre la vue « Surveillances » : toujours définir `MULTITOOL_FIXTURE_TEMP`**, sans quoi « Nettoyer maintenant » viserait le vrai dossier temporaire.

### Vérification de version au lancement

`src-tauri/src/update.rs` : interroge `https://api.github.com/repos/LecyonM/multitool/releases/latest` (gratuit, 60 requêtes par heure et par adresse IP sans
jeton), compare numériquement à `CARGO_PKG_VERSION` (brouillons et préversions ignorés), n'accepte qu'un lien de téléchargement sous l'adresse du dépôt, et
l'ouvre avec le navigateur du système (`open_update_page`). Une erreur (hors-ligne, limite atteinte, aucune version publiée = 404) est silencieuse.
L'interface (`checkForUpdate()` dans `app.js`) affiche le bandeau ; « Plus tard » ne vaut que pour la session.

**Installation automatique** (`install_update`, `update::install`) : choix de l'utilisateur, **sans** `tauri-plugin-updater` (qui exigerait une clé de signature à créer et
à stocker comme secret GitHub). À la place : le fichier est téléchargé dans `%TEMP%/multitool-update` depuis un lien du dépôt seulement, avec un nom de fichier
nettoyé, puis son **SHA-256 est comparé à l'empreinte `digest` que GitHub publie pour chaque fichier de la release** (à défaut, la taille exacte ; sans l'une ni
l'autre, refus). Fichier non conforme = supprimé, rien n'est lancé. Windows : `powershell Start-Process <setup.exe> /P /R /UPDATE` (mode passif de l'installateur
NSIS de Tauri, relance à la fin ; `Start-Process` pour que l'élévation s'affiche si besoin), puis fermeture de l'application 2,5 s plus tard. Linux : seulement si la
variable `APPIMAGE` désigne le fichier en cours d'exécution, qui est remplacé par renommage atomique, puis relancé. Le bandeau n'affiche « Mettre à jour maintenant »
que si `auto` est vrai (système compatible + empreinte ou taille connue). Limite de sécurité : l'empreinte vient de GitHub, donc protège contre un fichier corrompu
ou remplacé en route, pas contre un compte GitHub piraté (aucune signature de code n'est vérifiée).
Pour les tests, la variable `MULTITOOL_UPDATE_URL` redirige la vérification, uniquement dans une compilation avec la fonction `uninstaller-fixture`.

### Afficher une barre de progression

Un utilitaire long implémente en plus `run_with_progress` (sa méthode `run` peut simplement l'appeler avec `&|_| {}`).
Chaque appel à `progress(...)` met à jour la barre. Sans cette méthode, l'utilitaire fonctionne comme avant, sans barre.

```rust
use multitool_core::ProgressUpdate;

fn run(&self, input: &Input) -> Result<Output, UtilityError> {
    self.run_with_progress(input, &|_| {})
}

fn run_with_progress(
    &self,
    _input: &Input,
    progress: &dyn Fn(ProgressUpdate),
) -> Result<Output, UtilityError> {
    for etape in 1..=10 {
        // … travail …
        progress(ProgressUpdate::new(etape as f64 / 10.0, format!("Étape {etape} sur 10")));
    }
    Ok(Output::text("Terminé"))
}
```

- `ProgressUpdate::new(fraction, message)` : `fraction` va de 0.0 à 1.0 (borné automatiquement).
- `ProgressUpdate::indeterminate(message)` : durée inconnue, barre sans pourcentage.
- Limiter la fréquence des appels (environ 8 par seconde suffisent) : le téléchargeur de vidéo en donne un exemple.

### Traduire un texte (français / anglais)

Le français est la langue source : chaque texte visible est écrit **avec son équivalent anglais, à l'endroit où il est produit**. Rien d'autre à enregistrer.

```rust
use multitool_core::i18n::{tr, LocalDecimal};
use multitool_core::tf;

Field::text("host", tr("Adresse à tester", "Address to test"))          // texte fixe : tr("français", "english")
let message = tf!("{n} machine(s) trouvée(s) en {secs} s", "{n} host(s) found in {secs} s", n = found, secs = elapsed);
let text = latency.to_string().local_decimal();                         // « 1,5 » en français, « 1.5 » en anglais
```

- `tr` renvoie un `&'static str` : il convient aussi aux `fn …() -> &'static str`. `tf!` accepte les variables du contexte (`{x}`), les arguments nommés et les arguments positionnels, **dans les deux textes** ; il produit un `String`.
- **Ne pas traduire** : ce qu'on *lit* dans la sortie d'une commande système (le programme analyse du français, de l'anglais…), les identifiants, les clés de JSON (`resultat`, `tableau`), les noms de catégories (`"Réseau"`… restent des clés ; `descriptors()` les traduit à l'affichage).
- **Ne pas comparer** un texte traduit à une constante : ranger les cas dans un `enum` et ne traduire qu'à l'affichage. Une ligne de résultat qu'une règle de surveillance compare d'un relevé à l'autre garde la langue de la surveillance (`Watch.lang`, appliquée par `with_lang`).
- **Libellés lus par l'interface** : certains écrans JavaScript lisent un libellé produit par un outil (« Saut » / « Hop » pour la carte du traceroute, « Points graves » / « Serious issues » pour le tableau de bord, « Fichiers concernés maintenant » / « Files affected now » pour le nettoyage planifié, « Confiance » / « Trust » et « NON DE CONFIANCE » / « NOT TRUSTED » pour le certificat TLS…). Ces textes anglais sont figés par des tests Rust : ne pas les reformuler sans adapter le JavaScript.
- **Mots saisis par l'utilisateur et erreurs reconnues par leur texte** : quand l'utilisateur tape un mot-clé, les deux langues sont acceptées (filtres du récepteur syslog `gravité:` / `severity:`, préréglages du scanner de ports `bases` / `databases`, options `lisible` / `readable` des mots de passe aléatoires, noms de villes des fuseaux horaires) ; quand le programme reconnaît une de ses propres erreurs à son texte (limite quotidienne du traducteur, « début conservé » du téléchargeur de vidéos, signature « obsolète » d'un certificat), le repère existe dans les deux langues (`QUOTA_MARKS`, `direct::is_kept`). Les noms de langues du traducteur ont trois colonnes (`code`, français, anglais) et `languages::options()` choisit celle de la langue courante.
- **Fiche d'aide** : `ui/help/en/<id>.json`, **obligatoire** pour chaque fiche française (le test `english_help_sheets_are_well_formed` échoue sinon) : mêmes clés, même nombre d'étapes et de conseils, mêmes champs dans `example.values` (dont on traduit les valeurs qui sont du texte), un `alt` d'image non vide, aucune lettre accentuée ni guillemets « » (utiliser “ ”). Les noms de boutons et de champs cités dans la fiche sont ceux de l'interface anglaise. L'interface retombe sur la fiche française seulement si le fichier anglais est absent ou illisible. La capture anglaise est à part (`ui/help/shot/en/<id>.json`) ; si elle manque, l'interface montre la française.
- **Tests** : un test qui lit du texte français garde la langue par défaut ; pour vérifier l'anglais, `multitool_core::with_lang(Lang::En, || …)`. Le test `english_descriptors_contain_no_french` (`crates/utilities/src/lib.rs`) refuse toute lettre accentuée dans les textes anglais (nom, description, champs, options) de **tous** les outils : un nouvel outil doit donc avoir ses textes anglais dès sa création, et un test d'anglais qui lance l'outil sous `with_lang` (libellés, erreurs, valeurs couplées).
- **JavaScript** : `const { t } = window.MultitoolI18n;` puis `t('Texte français', 'English text')` ; pour le HTML statique, `data-en`, `data-en-title`, `data-en-aria-label`, `data-en-placeholder`, `data-en-alt`. Dates et nombres : `I18N.locale`.

### Garder les fonctions courtes

Une fonction `run` qui dépasse une centaine de lignes se découpe : une étape par fonction, dans l'ordre où elles s'enchaînent.
Les utilitaires existants suivent le même plan, qu'on retrouve par exemple dans le scanner de ports (`network_tools/port_scan.rs`) :

1. **vérifier la saisie** et la ranger dans une structure (`Request::from_input`), pour que les erreurs de saisie soient toutes au même endroit et avant tout travail ;
2. **faire le travail** (`scan`), qui annonce l'avancement avec `progress(...)` ;
3. **construire le résultat** (`findings`, `notes`), sans relire la saisie.

Chaque étape se teste seule, sans serveur ni fenêtre. Pour un lecteur de texte caractère par caractère (comme le lexeur des règles
dans `file_scanner/rules.rs`), une structure qui porte la position et une méthode par sorte de jeton remplacent un grand `match`.
Attention : `Output::with_text` **remplace** le texte, il n'y ajoute pas ; pour plusieurs remarques, on les rassemble d'abord puis on appelle `with_text` une fois.

## Compiler et lancer

### Prérequis

- [Rust](https://rustup.rs) (version stable récente)
- [Node.js](https://nodejs.org) 20 ou plus (uniquement pour l'outil `tauri`, l'interface n'a pas d'étape de build)
- **Windows** : WebView2 (déjà présent sur Windows 11) et les outils de compilation C++ de Visual Studio
- **Linux** : `libwebkit2gtk-4.1-dev build-essential libxdo-dev libssl-dev libayatana-appindicator3-dev librsvg2-dev`
- **macOS** : les outils en ligne de commande Xcode (`xcode-select --install`)

### Commandes

```bash
npm install        # une seule fois
npm run dev        # lance l'application en mode développement
npm run build      # produit l'exécutable et les installeurs de la plateforme courante
npm test           # tests du noyau et des utilitaires (sans dépendances système)
```

## Compilation Windows / Linux / macOS

Un exécutable ne peut pas se compiler pour un autre système depuis le sien : chaque version est produite
sur son propre système. Le workflow `.github/workflows/build.yml` le fait automatiquement sur GitHub
(Windows en premier, puis Linux et macOS), à chaque envoi de code, sur les trois systèmes en parallèle.

| Système | Fichiers produits |
|---|---|
| Windows | Installateur `Multitool_<version>_x64-setup.exe` (voir [Installer sur Windows](installation.md#installer-sur-windows)) et archive `Multitool_<version>_x64-portable.zip` (`Multitool.exe` + `portable.txt`, voir [Mode portable](installation.md#mode-portable-clé-usb-sans-installation)) |
| Linux | `.AppImage`, `.deb`, `.rpm` |
| macOS | `.dmg` (processeurs Intel et Apple, version universelle) |

Les fichiers se récupèrent dans l'onglet **Actions** du dépôt GitHub, rubrique *Artifacts*
de l'exécution (`multitool-windows`, `multitool-linux`, `multitool-macos`).
On peut aussi lancer la compilation à la main (bouton « Run workflow »).

Les tests Windows et macOS sont « en observation » (un échec y est signalé sans bloquer) ; seuls les tests Linux bloquent la compilation. Quand GitHub annule les tests macOS faute de machine disponible, la compilation démarre quand même (`if: !cancelled() && needs.tests.result != 'failure'`) ; il suffit de relancer les jobs annulés (« Re-run failed jobs ») pour obtenir leur résultat.

Pour ne compiler que Windows pour l'instant, supprimer les blocs `linux` et `macos` de la matrice
dans `.github/workflows/build.yml`.

**Pas de signature de code payante** (décision du 26 décembre 2026, idée D2 abandonnée) : ni certificat Windows, ni abonnement Apple. Ce que fait la compilation à la place :
- macOS : `bundle.macOS.signingIdentity` vaut `"-"` (signature « ad hoc » gratuite, sans notarisation) ; voir [Installer sur macOS](installation.md#installer-sur-macos) pour l'ouvrir la première fois.
- Windows : l'installateur reste non signé, SmartScreen peut afficher un avertissement et Smart App Control peut bloquer l'installation.
- Toutes les plateformes : l'étape « Sommes de contrôle SHA-256 » de `build.yml` écrit `SHA256SUMS-<système>.txt` à côté des fichiers produits (voir [Vérifier un téléchargement](installation.md#vérifier-un-téléchargement-installateurs-non-signés)).
Pour signer un jour : un certificat Windows en nuage et la variable `bundle.windows.signCommand`, ou les variables `APPLE_*` de Tauri pour macOS ; rien d'autre n'est à changer dans le code.

## Installateur Windows

Le fichier distribué est un installateur unique : **`Multitool_<version>_x64-setup.exe`** (le numéro suit la
version écrite dans `src-tauri/tauri.conf.json`). Réglages dans `bundle.windows.nsis` de ce fichier :

- assistant d'installation **en français**, sans choix de langue ;
- installation **pour l'utilisateur courant** : aucun droit administrateur n'est demandé ;
- logo du programme et de l'installateur, bandeaux de l'assistant (`src-tauri/installer/sidebar.bmp` et `header.bmp`) ;
- WebView2, le composant d'affichage de l'application, est déjà présent sous Windows 11. Sous Windows 10,
  l'installateur le télécharge si besoin (connexion internet nécessaire à ce moment-là).

**Obtenir le `.exe`** : il doit être compilé sous Windows ; deux façons de faire.

1. **Avec GitHub, sans rien installer sur votre PC.** Envoyer le projet sur un dépôt GitHub, puis onglet *Actions*,
   « Compilation », bouton *Run workflow* : le fichier est dans l'artefact `multitool-windows`. En publiant une
   étiquette de version (`git tag v0.1.0` puis `git push --tags`), le fichier est en plus joint à une
   *version* GitHub, avec un lien de téléchargement direct.
2. **Sur un PC Windows.** Installer [Rust](https://rustup.rs), [Node.js](https://nodejs.org) 20 ou plus et les outils
   de compilation C++ de Visual Studio, puis, dans le dossier du projet :

   ```bash
   npm install
   npm run build -- --bundles nsis
   ```

   Le fichier est produit dans `target\release\bundle\nsis\`.

## Logo

Logo actuel : le **n° 9, « outils croisés »** (clé à fourche et tournevis), `logos/09-outils-croises.svg`.
Il est utilisé pour l'icône du programme (Windows, macOS, Linux), l'installateur et le coin haut gauche de l'interface.

Douze propositions sont rangées dans `logos/` (un SVG modifiable et un PNG chacune). La planche
`logos/planche-des-logos.png` les montre toutes :

| N° | Nom | Idée |
|---|---|---|
| 1 | `01-canif` | Éventail de quatre lames, comme un couteau multifonction |
| 2 | `02-quadrille` | Quatre carrés (premier logo du projet) |
| 3 | `03-ecrou` | Écrou hexagonal et son filetage |
| 4 | `04-monogramme` | Lettre M massive avec un point d'ambre |
| 5 | `05-engrenage` | Engrenage à huit dents |
| 6 | `06-mallette` | Boîte à outils |
| 7 | `07-hub` | Un centre relié à six utilitaires de couleurs différentes |
| 8 | `08-cube` | Cube modulaire en trois faces |
| 9 | `09-outils-croises` | Clé à fourche et tournevis croisés (**retenu**) |
| 10 | `10-tiroirs` | Meuble à trois tiroirs, un par famille d'utilitaires |
| 11 | `11-vis` | Tête de vis à fente |
| 12 | `12-arches` | Un « m » dessiné comme trois poignées |

**Changer de logo** (n'importe quel SVG carré convient, y compris un dessin personnel) :

```bash
npm run logo -- logos/05-engrenage.svg   # icônes de l'application + logo de l'interface
python scripts/installer-images.py       # bandeaux de l'installateur (Python 3 + Pillow)
```

Puis recompiler. `npm run logo` recrée tous les formats d'icônes (`.ico` Windows de 16 à 256 px, `.icns` macOS, PNG).
Le second script s'appuie sur l'icône que le premier vient de produire : toujours les lancer dans cet ordre.

**Régénérer les données de la carte** (villes, noms de pays, relief fin ; inutile tant qu'on ne les change pas) :

```bash
pip install shapely
python scripts/build-geomap-data.py            # places + detail ; ou « places » / « detail » seul
```

Le script télécharge les fichiers GeoJSON de Natural Earth v5.1.2 (domaine public, dépôt `nvkelso/natural-earth-vector`) dans `scripts/.geomap-cache/` (ignoré par git ; `--cache DIR` pour un autre dossier) puis écrit `ui/js/geomap-places.js` et `ui/js/geomap-detail.js`. Les chemins sont simplifiés (0,006° pour les terres et frontières, 0,015° pour les régions) et rangés en tuiles de 10° ; les terres se recouvrent de 0,02° pour qu'aucun trait ne marque la jonction entre deux tuiles.

## Tests

`cargo test` vérifie :

- le registre (exécution, identifiant inconnu, identifiants en double) ;
- chaque utilitaire (cas normaux, accents, saisies invalides) ;
- que tous les utilitaires déclarent des métadonnées valides (identifiant correct, champs sans doublon) ;
- la progression (ordre des mises à jour, valeurs bornées, utilitaires sans progression) et le champ dossier ;
- le téléchargeur de vidéo, contre un serveur HTTP local lancé par les tests (téléchargement et progression,
  redirection, page web, lien introuvable, serveur injoignable, noms de fichiers dangereux, fichiers déjà présents),
  puis contre un serveur qui gère `Range`/`If-Range` et coupe des connexions (reprise, file d'attente, journal : `testserver.rs`,
  `resume_tests.rs`) et un faux yt-dlp ; un essai avec le vrai yt-dlp est lancé en plus quand il est installé.
  Aucun accès à internet n'est nécessaire ;
- les scanners : lecture des réseaux (CIDR, plages, listes, limites), des ports et de la table ARP (formats Linux, macOS et Windows),
  détection d'une machine et de ports ouverts / fermés avec bannière contre des serveurs locaux, balayage des 65 535 ports,
  refus des adresses publiques sans autorisation, progression jusqu'à 100 % ;
- le tableau de résultats du noyau (`Grid`, compatibilité avec les anciens résultats) ;
- le désinstalleur (voir sa section) ;
- les outils de diagnostic réseau (voir leur section) ;
- l'audit de sécurité (voir sa section) ;
- les outils disque, la fiche de la machine et le gestionnaire de démarrage (voir leurs sections) ;
- la capture de paquets : décodage, filtre, mémoire, export, et une vraie capture sur `lo` (ignorée proprement sans libpcap ni droits) ;
- la vérification de version (comparaison, préversions, liens refusés).
