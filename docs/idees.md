# Feuille de route

Toutes les idées ci-dessous ont été **validées par l'utilisateur le 23/12/2026** (100 %). Elles sont traitées par petites versions,
dans l'ordre de valeur : B1, A1, C1, C2, A5, D1 d'abord, puis le reste. La colonne « État » est tenue à jour à chaque version.
Les idées marquées « externe » dépendent d'un service tiers (non testable sans internet depuis l'environnement de développement).

| N° | Idée | État |
|---|---|---|
| A1 | Fuites DNS/IPv6 avec un VPN, type de NAT, MTU du chemin | fait : fuites (v0.20.0), type de NAT par STUN et MTU du chemin (v0.54.0), deux cases de « Informations sur ma connexion » |
| A2 | Wi-Fi dans « Informations de connexion » : canal, bande, signal, canaux voisins | fait via l'Analyseur Wi-Fi (v0.19.0) |
| A3 | DNS : DoH, test DNSSEC avec domaine invalide, comparaison avec le DNS de la box | fait (v0.23.0) |
| A4 | Latence : débit multi-flux, gigue par paquet, verdict visioconférence | fait (v0.55.0) : gigue et verdict (v0.24.0), puis débit multi-flux (1 à 8 flux, répartition, comparaison avec un seul flux) |
| A5 | Traceroute : carte du trajet, pays et opérateur par saut, mode MTR | fait (v0.22.0) ; détail : MTR existant ; pays et opérateur par saut faits (v0.21.0) ; carte du trajet faite (v0.22.0) |
| A6 | Ports : versions de services vs versions vulnérables, export Nmap XML, comparaison avec le scan précédent | fait (v0.46.0) : liste prudente de 7 cas documentés, export XML Nmap (bouton générique `with_download`), comparaison via le bouton commun |
| A7 | DNS/TLS/en-têtes : historique, versions TLS acceptées, suites de chiffrement, HSTS preload | fait : versions TLS et suites de chiffrement (v0.47.0), HSTS preload (v0.48.0) ; l'historique est couvert par le bouton commun de comparaison |
| A8 | Géolocalisation : plusieurs sources, détection VPN/proxy/Tor, réputation, mode par lot | fait : mode par lot et extraction depuis un journal (v0.51.0) ; deuxième source (ipinfo.io), type de réseau (VPN / hébergeur), sortie Tor et listes noires DNS, sans clé (v0.74.0) ; essayé sur de faux services seulement |
| A9 | Capture : suivre le flux TCP, statistiques par conversation, détection d'anomalies | fait (v0.49.0) : suivi du flux dans le détail d'un paquet, 4 détections dans la synthèse (statistiques par conversation et décodage TLS existaient) ; carte des destinations non faite |
| A10 | Syslog : règles d'alerte, export tournant ; Ping : alertes, SLA mensuel, graphique | fait : syslog (v0.52.0) : règles d'alerte, fichiers qui tournent, adresses IP citées ; ping continu (v0.53.0) : alertes et notification système, courbe de latence, SLA mensuel |
| A11 | ARP/DHCP : appareil inconnu, doublon d'IP, deux serveurs DHCP | fait (v0.36.0) : appareil inconnu, passerelle à MAC partagée ; deux serveurs DHCP déjà couverts ; doublon d'IP non faisable sans sondage ARP actif |
| A12 | Machine/Audit : S.M.A.R.T., mises à jour en attente, audit en PDF, comparaison avec le précédent | fait (v0.50.0) : S.M.A.R.T. et mises à jour en attente dans la fiche de la machine (deux cases) ; l'audit s'exporte déjà en PDF et se compare au relevé précédent grâce aux boutons communs |
| A13 | Disque : treemap, images similaires, nettoyage planifié | **fait** : treemap (v0.59.0, carte cliquable dans l'Analyseur d'espace disque), images semblables (v0.60.0, mode du Détecteur de doublons), nettoyage planifié (v0.71.0, rubrique de la vue « Surveillances », pas le planificateur du système : il tourne tant que Multitool est ouvert ou dans la zone de notification) |
| A14 | Scanner de fichiers : réputation du hash, règles YARA, dossier entier | fait : dossier entier, règles YARA simplifiées et liste d'empreintes connues (v0.56.0) ; réputation de l'empreinte SHA-256 par CIRCL hashlookup, sans clé, pour un seul fichier (v0.75.0) ; essayé sur un faux service seulement (VirusTotal et équivalents demandent une clé : non faits) |
| A15 | Désinstalleur/Démarrage : impact au boot, point de restauration, programmes rarement utilisés | **fait** (v0.72.0, propre à Windows, **non vérifié sous Windows** : seules les analyses sont essayées sur des données factices) : colonne « Impact au démarrage » (journal Diagnostics-Performance), case « point de restauration avant désinstallation », mode « programmes rarement utilisés » (UserAssist) |
| A16 | Encodage : mots de passe + entropie, JWT RS256/ES256, QR code, fuseaux horaires | fait : mots de passe, force/entropie et JWT RS/PS/ES/EdDSA faits (v0.39.0), QR code fait (v0.40.0, outil « Générateur de QR codes »), fuseaux horaires faits (v0.41.0) |
| A17 | Traducteur/Vidéos : traduction par lot, mémoire de traduction, file d'attente avec reprise | fait : traduction par lot (.txt, .md, .srt, .vtt) et mémoire de traduction locale, qui sert aussi de reprise après la limite quotidienne (v0.57.0) ; file d'attente de liens avec reprise des téléchargements interrompus, nouvelles tentatives et journal des vidéos terminées (v0.58.0) |
| B1 | Rapport complet de diagnostic en un clic (PDF) | fait (v0.18.0) |
| B2 | Surveillance en arrière-plan avec icône et notifications | fait (v0.69.0) : bouton « Surveiller… » sur 23 outils en lecture seule, 4 règles (ligne qui apparaît ou disparaît, chiffre de la synthèse, échec / rétablissement, mot), vue « Surveillances », alertes et notifications du système, icône de la zone de notification, instance unique |
| B3 | Profils / favoris de paramètres | fait (v0.37.0) : étoile + groupe « Favorites », profils nommés par outil |
| B4 | Tableau de bord personnalisable | fait (v0.61.0) : afficher/masquer et ranger les 8 tuiles (Monter/Descendre au clavier), choix mémorisé ; pas de glisser-déposer ni de tuiles supplémentaires |
| B5 | Palette de commandes (Ctrl+K) | fait (v0.32.0) : Ctrl+Maj+P, outils et actions ; Ctrl+K cherche toujours les outils |
| B6 | Ligne de commande (`multitool run … --json`) | fait (v0.31.0) : exécutable `multitool-cli` |
| B7 | Historique durable chiffré (optionnel) | fait (v0.68.0) : réglage « Conservé / Conservé et chiffré / Non conservé » dans le menu « Apparence et historique », chiffrement AES-GCM par mot de passe (PBKDF2), effacement, changement de mot de passe |
| B8 | Mode portable | fait (v0.67.0) : fichier `portable.txt` à côté du programme, données dans `Multitool-data`, badge « portable », archive `.zip` Windows ; mise à jour automatique désactivée sous Windows en mode portable |
| B9 | Interface en anglais | **fait** (v0.76.0 fondations, v0.77.0 à v0.80.0 : les 55 outils, v0.81.0 : les 55 fiches d'aide) : sélecteur de langue, interface, tableau de bord, surveillances, palette, carte, ligne de commande, export, tous les outils, toutes les fiches d'aide et leurs captures (v0.99.0) traduits ; seule cette documentation reste en français |
| B10 | Accessibilité (lecteur d'écran, clavier dans les tableaux) | fait (v0.38.0) : légendes de tableaux, flèches entre cases, libellés ; non essayé avec un vrai lecteur d'écran |
| C1 | Test de fuite DNS/IP (VPN) | fait (v0.20.0) |
| C2 | Analyseur Wi-Fi | fait (v0.19.0) |
| C3 | Bande passante par application | fait (v0.70.0) : outil « Bande passante par application » (capture de 3 à 120 s, paquets rattachés aux programmes, carte proportionnelle, tableau des débits) |
| C4 | Test de port ouvert depuis Internet | fait (v0.73.0) : outil « Port ouvert depuis Internet » (portchecker.io, sans clé), croisé avec les ports en écoute ; essayé sur un faux service seulement |
| C5 | Suivi d'expiration de domaines | fait (v0.15.0) : champ « Surveiller plusieurs domaines » de Whois / RDAP, tableau d'échéances trié |
| C6 | Testeur d'e-mail (SMTP, SPF/DKIM/DMARC) | fait (v0.63.0) : `mail_tester`, DNS du domaine (MX, SPF, DKIM, DMARC, MTA-STS, TLS-RPT) puis dialogue SMTP avec chaque MX (STARTTLS, certificat, AUTH, DNS inverse) ; n'envoie aucun message ; non essayé sur un vrai serveur public |
| C7 | Client SNMP + découverte mDNS/UPnP | fait : client SNMP (v0.64.0, `snmp_client`) et découverte d'appareils (v0.66.0, `service_discovery`, mDNS + UPnP, essayés avec des appareils factices écrits à part) |
| C8 | Test NTP (dérive de l'horloge) | fait (v0.25.0) |
| C9 | Vérificateur de mot de passe compromis | fait (v0.29.0) |
| C10 | Analyseur de liens/courriels suspects | fait (v0.42.0) : liens (déguisements, homographes, marques) et en-têtes de courriel (SPF/DKIM/DMARC, chemin) ; le suivi des redirections reste dans « En-têtes HTTP » |
| C11 | Effaceur sécurisé de fichiers | fait (v0.45.0) : écrasement 1/3/7 passages, aperçu, confirmation, garde-fous ; fiabilité limitée sur SSD (dit dans l'outil) |
| C12 | Moniteur de processus et ressources | fait (v0.30.0) |
| C13 | Renommage en masse / rangement de dossier | fait : renommage (v0.33.0), rangement par type/date/extension (v0.44.0) |
| C14 | Comparateur de dossiers | fait (v0.28.0) |
| C15 | Éditeur du fichier hosts | fait (v0.34.0) |
| C16 | Visionneuse de journaux d'événements | fait (v0.35.0) |
| C17 | Convertisseur de formats, comparateur de textes, testeur de regex, générateur de QR codes | fait : testeur de regex (v0.26.0), comparateur de textes (v0.27.0), générateur de QR codes (v0.40.0), convertisseur de formats (v0.43.0) |
| D1 | Tests CI sur Windows et macOS | fait (en observation, v0.17.3) |
| D2 | Signature Windows et notarisation macOS | **abandonné** (26 décembre 2026) : tout est payant (abonnement Apple, certificat Windows, voir le comparatif du journal) et aucun service payant n'est accepté. À la place (v0.81.1) : signature « ad hoc » gratuite sous macOS, sommes de contrôle SHA-256 publiées avec chaque version, explications SmartScreen, Smart App Control et Gatekeeper dans `docs/installation.md` |
| D3 | Découper les 4 dernières fonctions longues | fait (v0.62.0) : sept fonctions de 115 à 229 lignes découpées ; reste `security_audit/windows.rs::evaluate` (propre à Windows, non essayable ici) |

## Nouveaux outils choisis par Eliot (26 décembre 2026)

Neuf outils validés parmi une liste de seize propositions (rien côté réseau). Ils sont faits un par un, une version par outil.

| N° | Outil | État |
|---|---|---|
| E1 | Lecteur de QR codes (`qr_reader`) | fait (v0.82.0) |
| E2 | Archives zip (`zip_archive` : voir, extraire, créer, aperçu, protection zip-slip) | fait (v0.83.0) |
| E3 | Surveillance d'un dossier (`folder_watch` : référence, puis fichiers modifiés, ajoutés, supprimés, déplacés) | fait (v0.84.0) |
| E4 | Métadonnées des fichiers (`file_metadata` : lire et supprimer dans les photos, PDF, documents Office et LibreOffice) | fait (v0.85.0) |
| E5 | Images en lot (`image_batch` : réduire, convertir en JPEG, PNG ou WebP, alléger, avec aperçu chiffré) | fait (v0.86.0) |
| E6 | Analyseur de journaux (`log_analyzer` : accès web Apache/nginx, authentification SSH, gzip, adresses à surveiller) | fait (v0.87.0) |
| E7 | Outils de certificats (`cert_tools` : lecture d'un fichier, certificat auto-signé, demande CSR) | fait (v0.88.0) |
| E8 | Tâches planifiées (Planificateur Windows, cron, minuteries systemd ; désactiver, supprimer, restaurer ; launchd de macOS) | fait (v0.89.0, v0.94.0, v0.96.0) |
| E9 | Moniteur de performances (`performance_monitor` : courbes en direct du processeur, de la mémoire, des disques et des cartes réseau ; alertes et historique long) | fait (v0.90.0, v0.95.0) |

## Annexe : détail des idées (revue de code, décembre 2026)

Pistes classées par intérêt, issues de la revue complète du code (décembre 2026). **Rien ici n'est implémenté** : chaque nouvel outil
est soumis à validation avant d'être écrit (consigne du projet). Les idées marquées ⚙ ne demandent aucun service externe.

## 1. Approfondir les outils existants

| Outil | Pour aller plus loin |
|---|---|
| Informations de connexion | ✅ (v0.54.0 pour NAT et MTU) ⚙ Détection des fuites DNS et IPv6 (la requête passe-t-elle bien par le VPN ?) ; type de NAT (STUN) ; MTU réelle du chemin ; wifi : canal, bande, force du signal, norme (n/ac/ax) et canaux voisins saturés. |
| Test DNS | DNS sur HTTPS (DoH) en plus de DoT ; comparaison avec le DNS de la box ; test de la validation DNSSEC avec un domaine volontairement invalide ; temps de résolution à froid et en cache. |
| Latence / débit | Test de débit multi-flux ; stabilité sur 24 h avec courbe ; gigue (jitter) par paquet ; vérification du chemin IPv4 contre IPv6 ; comparaison avec un seuil de visioconférence (« Teams/Zoom OK ? »). |
| Traceroute | Carte du trajet (réutiliser la carte zoomable de la géolocalisation) ; pays et opérateur de chaque saut ; détection du saut où la latence explose ; mode MTR (statistiques continues par saut). |
| Scanner de ports | ✅ (v0.46.0) Détection de version des services (bannières déjà lues) rapprochée d'une liste de versions vulnérables connues ; export au format Nmap XML ; comparaison avec le scan précédent (« nouveau port ouvert depuis hier »). |
| DNS / Whois / TLS / en-têtes | Historique des changements d'enregistrements ; alerte d'expiration de certificat par courriel/notification ; ✅ (v0.47.0) versions TLS acceptées (SSL 3.0 à 1.3) et suites de chiffrement ; ✅ (v0.48.0) HSTS preload ; transparence des certificats. |
| Géolocalisation d'IP | Plusieurs sources comparées (la position diffère-t-elle ?) ; détection VPN/proxy/Tor ; réputation de l'adresse (listes noires) ; géolocalisation par lot (liste d'IP, journal de pare-feu). |
| Capture de paquets | ✅ (v0.49.0, sauf la carte des destinations) ⚙ Reconstruction de flux TCP (« suivre le flux ») ; statistiques par conversation et carte des destinations ; décodage TLS (SNI, version) ; détection d'anomalies (scan de ports, ARP spoofing). |
| Journaux Syslog | ✅ (v0.52.0) Règles d'alerte (mot-clé, gravité) ; export vers fichier tournant ; liste des IP citées (à géolocaliser par lot). |
| Ping continu | ✅ (v0.53.0) Seuils d'alerte et notification ; export de la disponibilité mensuelle (SLA) ; graphique de latence. |
| Voisins ARP / Détecteur DHCP | ⚙ Détection d'intrus (appareil inconnu apparu) par comparaison à une liste de confiance ; alerte sur doublon d'adresse IP ou deux serveurs DHCP. |
| Fiche de la machine / Audit | ✅ (v0.50.0) ⚙ Santé des disques (S.M.A.R.T.) ; mises à jour de sécurité en attente ; export du rapport d'audit en PDF daté pour archivage ; comparaison avec l'audit précédent. |
| Espace disque / Doublons / Nettoyage | ✅ Treemap (carte des gros dossiers, v0.59.0) ; ✅ doublons à proximité (images semblables, v0.60.0) ; ⚙ planification d'un nettoyage ; mode « simulation » systématique avec gain estimé. |
| Scanner de fichiers | Réputation du hachage (VirusTotal, MalwareBazaar) en option avec clé d'API ; règles YARA importables ; analyse de dossier entier avec rapport. |
| Désinstalleur / Démarrage | ⚙ Impact au démarrage estimé (temps de boot) ; restauration d'une désinstallation (point de retour) ; programmes rarement utilisés. |
| Boîte à outils d'encodage | ⚙ Générateur de mots de passe et de phrases secrètes avec calcul d'entropie ; JWT RS256/ES256 (vérification) ; décodage de QR code ; convertisseur d'horodatages et de fuseaux. |
| Traducteur / Téléchargeur de vidéos | ⚙ Traduction par lot de fichiers et mémoire de traduction locale (faites, v0.57.0) ; file d'attente et reprise des téléchargements (faites, v0.58.0). |

## 2. Fonctions transversales

- ✅ (v0.61.0) **Tableau de bord personnalisable** : choisir et ordonner les tuiles (déjà un tableau de bord d'état, à rendre configurable).
- **Rapport complet de diagnostic** : un bouton qui enchaîne connexion, DNS, latence, traceroute, ports locaux et audit, puis produit **un seul PDF** daté à envoyer au support.
- **Profils / favoris** : enregistrer un jeu de paramètres (« Serveur bureau », « Box maison ») pour relancer un test en un clic.
- **Surveillance en arrière-plan** : une icône dans la zone de notification qui relance un test toutes les N minutes et alerte si quelque chose change (nouvel appareil, certificat proche d'expirer, perte de connexion).
- **Palette de commandes** (Ctrl+K) : chercher un outil ou une action au clavier.
- **Ligne de commande** : `multitool run dns_lookup --domaine exemple.fr --json`, pour l'automatisation et les scripts ; les outils existent déjà sans interface.
- **Historique durable (en option)** : conserver les résultats d'un outil sur disque (aujourd'hui uniquement en mémoire, par choix de confidentialité) avec chiffrement et purge.
- **Mode portable** : exécutable unique sans installation, utile pour intervenir chez un tiers.
- **Traduction de l'interface** (anglais) : les textes sont déjà regroupés dans les modules.
- **Accessibilité** : vérification au lecteur d'écran de chaque outil, navigation clavier complète des tableaux.

## 3. Nouveaux outils envisageables (à valider avant d'être créés)

**Réseau et Internet**
- **Test de fuite DNS / IP** ⚙ (VPN) : montre quel résolveur et quelle IP sont réellement vus.
- **Analyseur Wi-Fi** : réseaux voisins, canaux, force du signal, recommandations de canal.
- **Moniteur de bande passante par application** : qui consomme quoi, en direct.
- **Testeur de ports ouverts depuis Internet** (accessibilité d'un port de la box).
- **Recherche de nom de domaine / disponibilité** et **suivi d'expiration de domaines**.
- **Testeur d'e-mail** : envoi test SMTP, vérification de la configuration SPF/DKIM/DMARC en conditions réelles.
- **Client SNMP** (imprimantes, switchs) et **découverte mDNS/UPnP** (appareils connectés).
- **Test de serveur de temps (NTP)** : dérive de l'horloge de la machine.
- **Générateur d'URL de test / webhook local** pour déboguer des API.

**Sécurité**
- **Vérificateur de fuite de mot de passe** (k-anonymat, sans envoyer le mot de passe).
- **Analyseur de liens et de courriels suspects** (en-têtes, redirections, domaines ressemblants).
- **Coffre de notes chiffré** local.
- **Effaceur sécurisé de fichiers** ⚙.

**Système et fichiers**
- **Moniteur de processus et de ressources** ⚙ (qui ralentit la machine) avec historique.
- **Santé de la batterie et des disques** ⚙ en suivi dans le temps.
- **Renommage en masse** ⚙ et **organisation automatique d'un dossier** (par date/type).
- **Comparateur de dossiers** ⚙ (synchronisation à blanc).
- **Gestionnaire du fichier hosts** ⚙ avec sauvegarde.
- **Visionneuse de journaux d'événements** (Windows, journald) avec filtres.

**Texte et divers**
- **Convertisseur de formats** (JSON/YAML/CSV/XML) ⚙, **comparateur de textes** ⚙, **testeur d'expressions régulières** ⚙, **générateur de QR codes** ⚙.

## 4. Qualité et maintenance

- **Tests Windows et macOS automatisés** : les parties spécifiques à ces systèmes (PowerShell, registre, `netstat`, `route`) ne sont aujourd'hui vérifiées que sous Linux ou par lecture. Une intégration continue qui exécute les tests sur les trois systèmes (matrice déjà présente pour la compilation) fermerait ce trou.
- **Serveurs de test intégrés** : généraliser le principe du faux service local (déjà utilisé pour la géolocalisation, le Whois et la capture d'aide) pour tester chaque appel réseau sans internet.
- **Installateur macOS signé / notarisé** et **signature Windows** : évitent les avertissements de sécurité au premier lancement.
- **Fonctions longues restantes** (seuil 100 lignes) : `network_tools/port_scan.rs`, `network_diagnostics/latency.rs`, `security_audit/secrets.rs` et `security_audit/windows.rs`, à découper comme l'a été l'analyse d'archives.
- **Suite e2e unifiée** : réparer et regrouper les scénarios d'interface (le scénario historique « complet » dépend du réseau).
