# Idées d'évolution

Pistes classées par intérêt, issues de la revue complète du code (décembre 2026). **Rien ici n'est implémenté** : chaque nouvel outil
est soumis à validation avant d'être écrit (consigne du projet). Les idées marquées ⚙ ne demandent aucun service externe.

## 1. Approfondir les outils existants

| Outil | Pour aller plus loin |
|---|---|
| Informations de connexion | ⚙ Détection des fuites DNS et IPv6 (la requête passe-t-elle bien par le VPN ?) ; type de NAT (STUN) ; MTU réelle du chemin ; wifi : canal, bande, force du signal, norme (n/ac/ax) et canaux voisins saturés. |
| Test DNS | DNS sur HTTPS (DoH) en plus de DoT ; comparaison avec le DNS de la box ; test de la validation DNSSEC avec un domaine volontairement invalide ; temps de résolution à froid et en cache. |
| Latence / débit | Test de débit multi-flux ; stabilité sur 24 h avec courbe ; gigue (jitter) par paquet ; vérification du chemin IPv4 contre IPv6 ; comparaison avec un seuil de visioconférence (« Teams/Zoom OK ? »). |
| Traceroute | Carte du trajet (réutiliser la carte zoomable de la géolocalisation) ; pays et opérateur de chaque saut ; détection du saut où la latence explose ; mode MTR (statistiques continues par saut). |
| Scanner de ports | ⚙ Détection de version des services (bannières déjà lues) rapprochée d'une liste de versions vulnérables connues ; export au format Nmap XML ; comparaison avec le scan précédent (« nouveau port ouvert depuis hier »). |
| DNS / Whois / TLS / en-têtes | Historique des changements d'enregistrements ; alerte d'expiration de certificat par courriel/notification ; versions TLS acceptées (1.0 à 1.3) et suites de chiffrement ; HSTS preload ; transparence des certificats. |
| Géolocalisation d'IP | Plusieurs sources comparées (la position diffère-t-elle ?) ; détection VPN/proxy/Tor ; réputation de l'adresse (listes noires) ; géolocalisation par lot (liste d'IP, journal de pare-feu). |
| Capture de paquets | ⚙ Reconstruction de flux TCP (« suivre le flux ») ; statistiques par conversation et carte des destinations ; décodage TLS (SNI, version) ; détection d'anomalies (scan de ports, ARP spoofing). |
| Journaux Syslog | Règles d'alerte (mot-clé, gravité) ; export vers fichier tournant ; géolocalisation des IP citées. |
| Ping continu | Seuils d'alerte et notification ; export de la disponibilité mensuelle (SLA) ; graphique de latence. |
| Voisins ARP / Détecteur DHCP | ⚙ Détection d'intrus (appareil inconnu apparu) par comparaison à une liste de confiance ; alerte sur doublon d'adresse IP ou deux serveurs DHCP. |
| Fiche de la machine / Audit | ⚙ Santé des disques (S.M.A.R.T.) ; mises à jour de sécurité en attente ; export du rapport d'audit en PDF daté pour archivage ; comparaison avec l'audit précédent. |
| Espace disque / Doublons / Nettoyage | ⚙ Treemap (carte des gros dossiers) ; doublons à proximité (images similaires) ; planification d'un nettoyage ; mode « simulation » systématique avec gain estimé. |
| Scanner de fichiers | Réputation du hachage (VirusTotal, MalwareBazaar) en option avec clé d'API ; règles YARA importables ; analyse de dossier entier avec rapport. |
| Désinstalleur / Démarrage | ⚙ Impact au démarrage estimé (temps de boot) ; restauration d'une désinstallation (point de retour) ; programmes rarement utilisés. |
| Boîte à outils d'encodage | ⚙ Générateur de mots de passe et de phrases secrètes avec calcul d'entropie ; JWT RS256/ES256 (vérification) ; décodage de QR code ; convertisseur d'horodatages et de fuseaux. |
| Traducteur / Téléchargeur de vidéos | Traduction par lot de fichiers ; mémoire de traduction locale ; file d'attente et reprise des téléchargements. |

## 2. Fonctions transversales

- **Tableau de bord personnalisable** : choisir et ordonner les tuiles (déjà un tableau de bord d'état, à rendre configurable).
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
