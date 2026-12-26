# Détail des outils

Pour chaque outil : ce qu'il fait, ses limites et ce qui a été vérifié (ou non) pendant le développement. Retour à l'[accueil](../README.md).

**Aide intégrée** : chaque outil a une icône « ? » à côté de son titre (mode d'emploi, exemple, capture réelle). Les captures viennent de l'application sous Linux avec des données de démonstration et des serveurs locaux : les valeurs sont illustratives. **Ordre** : dans chaque catégorie, les outils suivent un ordre de travail, « Informations sur ma connexion » en tête de Réseau.

**Tableau de bord** : l'accueil lit l'état de la machine avec `sysinfo` (`crates/utilities/src/status.rs`) et réutilise les résultats des outils lancés ; ses seuils d'alerte (disque 90 / 97 %, mémoire 90 %, processeur 90 % sur 5 relevés, 30 jours d'activité) sont des constantes en tête de `ui/js/dashboard.js`.

**Sommaire**

- [Téléchargeur de vidéo](#téléchargeur-de-vidéo)
- [Scanner de réseau et scanner de ports](#scanner-de-réseau-et-scanner-de-ports)
- [Outils de diagnostic réseau](#outils-de-diagnostic-réseau)
- [Capture de paquets en direct](#capture-de-paquets-en-direct)
- [Outils réseau de l'informaticien](#outils-réseau-de-linformaticien)
- [Outils disque](#outils-disque)
- [Audit de sécurité](#audit-de-sécurité)
- [Fiche de la machine et gestionnaire de démarrage](#fiche-de-la-machine-et-gestionnaire-de-démarrage)
- [Désinstalleur de programmes](#désinstalleur-de-programmes)
- [Traducteur](#traducteur)

## Téléchargeur de vidéo

Formulaire : **lien(s) de la vidéo** (un par ligne), **dossier de destination** (bouton « Parcourir… », dossier Téléchargements proposé la
première fois, puis le dernier dossier utilisé), **qualité maximale** (utilisée pour les sites vidéo seulement), **reprise**
(« Reprendre et sauter les vidéos terminées » par défaut, ou « Tout retélécharger ») et **nouvelles tentatives** en cas de coupure
(de 0 à 5, 2 par défaut).

Le moteur est choisi automatiquement :

| Lien | Moteur | Prérequis |
|---|---|---|
| Fichier direct (`.mp4`, `.webm`, `.mkv`…) | Téléchargement intégré à Multitool | Aucun |
| Page d'un site vidéo (YouTube, etc.) | [yt-dlp](https://github.com/yt-dlp/yt-dlp) | yt-dlp installé |

**Installer yt-dlp** (seulement pour les pages de sites vidéo) : Windows `winget install yt-dlp`,
macOS `brew install yt-dlp`, Linux `pip install yt-dlp`. Multitool le cherche dans cet ordre : la variable
d'environnement `MULTITOOL_YTDLP`, le dossier de l'application (on peut y déposer `yt-dlp.exe`), puis le `PATH`.
**ffmpeg** est facultatif : s'il est présent (même emplacements), la meilleure qualité est assemblée (image + son
séparés) ; sinon seuls les formats en un seul fichier sont demandés.

Comportement :

- La barre indique le pourcentage, la taille téléchargée, la vitesse et le temps restant. Si le serveur n'annonce pas
  la taille, la barre devient « En cours » sans pourcentage.
- Le fichier est écrit en `.part` puis renommé à la fin : une vidéo incomplète n'a jamais l'air d'une vidéo valide.
- Un fichier existant n'est jamais écrasé : le nouveau devient `video (1).mp4`, `video (2).mp4`…
- Les noms de fichiers sont rendus valides sur Windows, macOS et Linux et ne peuvent pas sortir du dossier choisi.
- Le dossier de destination est créé s'il n'existe pas.
- Lien introuvable (erreur 404 ou 410) : message « Lien introuvable » sans passer par yt-dlp. Autres erreurs du
  serveur (403, 429…) : yt-dlp prend le relais s'il est installé.
- Limite connue : il n'y a pas encore de bouton d'annulation.

### File d'attente

Plusieurs liens, un par ligne (les lignes vides et celles qui commencent par `#` sont ignorées, les doublons retirés ; 50 liens au plus),
sont traités l'un après l'autre. La barre indique « Vidéo 2 sur 5 : … ». **Un échec n'arrête pas les liens suivants** : le bilan donne
les compteurs (téléchargés, déjà téléchargés, interrompus, en échec, repris, doublons) et un tableau lien par lien (état, fichier, taille, méthode
et raison d'un échec). Avec un seul lien, le comportement et les messages d'erreur sont ceux d'avant.

Le fichier `.multitool-downloads.json`, dans le dossier de destination, retient pour chaque lien terminé le nom du fichier obtenu
et sa taille (2 000 entrées au plus). **Relancer la même liste ne télécharge que le reste** : un lien dont le fichier est toujours là,
avec la même taille, est « déjà téléchargé » et sauté. Supprimez ce fichier pour tout oublier ; « Tout retélécharger » l'ignore sans
rien écraser. Il n'est écrit que pour une file de plusieurs liens et contient les adresses des vidéos, en clair.

### Reprise après une coupure

- **Liens directs** : si la connexion se coupe en cours de route, le téléchargement reprend là où il s'est arrêté, après une attente
  croissante (3 s, 6 s, 9 s…), jusqu'au nombre de nouvelles tentatives choisi. La reprise envoie une requête HTTP `Range` accompagnée de
  `If-Range` avec l'`ETag` (fort) ou la date de modification reçus au départ : si le fichier a changé sur le serveur entre-temps, ou si le
  serveur ignore les plages, le téléchargement **repart de zéro** au lieu de coller deux versions. Sans `ETag` fort ni date de modification,
  la reprise est impossible : le début est supprimé et rien n'est réessayé.
- **Quand les tentatives sont épuisées**, le début du fichier est conservé (`nom.mp4.part` et sa fiche `nom.mp4.part.json`, à côté) et le
  message le dit : relancer le même lien (ou la même liste) reprend à cet endroit, même après avoir fermé l'application. Avec
  « Tout retélécharger », un début conservé est supprimé et rien n'est gardé après une coupure.
- Un début conservé n'écrase jamais un fichier du même nom apparu entre-temps (le résultat devient `video (1).mp4`).
- **Sites vidéo (yt-dlp)** : yt-dlp reprend lui-même ses fichiers partiels ; Multitool lui passe `--continue` (ou `--no-continue` pour « Tout retélécharger »)
  et gère ses nouvelles tentatives lui-même.
- Pour les essais, `MULTITOOL_DOWNLOAD_RETRY_MS` remplace l'attente avant la première nouvelle tentative (en millisecondes).
- **Tests** : faux serveur HTTP local qui gère `Range`, `If-Range`, `ETag`, `Last-Modified`, les réponses 206 et 416 et coupe des connexions
  (reprise dans la même exécution et à l'exécution suivante, fichier modifié, serveur qui ignore les plages, `ETag` faible, aucun validateur,
  début déjà complet, début plus long que le fichier, fichier apparu entre-temps, file d'attente avec échecs, relance de la même liste,
  « tout retélécharger », progression numérotée, yt-dlp simulé) et essai dans la vraie fenêtre. **Non vérifié** : la reprise avec de vrais serveurs
  de vidéos et le comportement de yt-dlp lui-même (absent de l'environnement de développement).

Ne téléchargez que des vidéos que vous avez le droit de copier, dans le respect des conditions des sites concernés.

## Scanner de réseau et scanner de ports

Les deux outils vivent dans `crates/utilities/src/modules/network_tools/` (un dossier, deux utilitaires) et fonctionnent
**sans droits administrateur** : ils utilisent le `ping` du système, la table ARP et des connexions TCP ordinaires.
Ils n'envoient donc pas de paquets bruts comme `nmap -sS` ; ils détectent moins de choses, mais n'exigent rien de spécial.

**Scanner de réseau** (équivalent de `nmap -sn 192.168.1.0/24`)

- Champ « Réseau ou adresses » : `192.168.1.0/24` (proposé par défaut pour le réseau de votre machine), plage `192.168.1.10-50`
  ou `192.168.1.10-192.168.1.20`, adresse seule, nom de machine, ou plusieurs éléments séparés par des virgules / espaces.
- Une machine est « active » si elle répond au `ping`, accepte **ou refuse** une connexion sur un port courant
  (80, 443, 22, 445, 139, 135, 3389, 8080 : un refus prouve qu'elle est là), ou figure dans la table ARP.
- Bouton **« Ajouter mes réseaux »** (à côté du champ) : lit les cartes réseau de la machine (Ethernet, Wi-Fi, VPN…) et ajoute
  leur réseau au champ (`192.168.1.0/24, 10.8.0.0/22`). Ce que vous aviez déjà écrit est conservé, un réseau déjà présent
  n'est pas ajouté deux fois, et le message sous le champ dit ce qui a été ajouté et sur quelle interface. Sont ignorés :
  boucle locale (127.x), adresses automatiques 169.254.x, liaisons /32. Un réseau plus grand que le maximum de 4096 machines
  est ramené au /24 de votre machine. Aucun paquet n'est envoyé : on lit seulement la liste des interfaces du système
  (crate `if-addrs`, code dans `local_networks.rs`).
- Résultat : tableau Adresse IP, Nom (recherche inverse, désactivable), Adresse MAC, Détectée par.
- Limites : 4096 machines par scan (un /20) ; IPv4 uniquement ; les adresses MAC ne sont visibles que sur le réseau local ;
  une machine dont le pare-feu bloque tout peut ne pas apparaître ; la table ARP peut garder quelques machines éteintes depuis peu.

**Scanner de ports**

- Champs : adresse IP ou nom de la machine, ports (`1-1024` par défaut, `22,80,443`, `20-25,80` ou `tous` pour 1 à 65 535),
  délai d'attente par port (600 ms par défaut).
- Verdict par port : ouvert (connexion acceptée), fermé (refus immédiat), sans réponse (pare-feu ou machine éteinte).
  Résultat : récapitulatif (testés, ouverts, fermés, sans réponse, durée) et tableau Port, Service, Aperçu
  (première ligne annoncée par le service, traduite en « logiciel version » : `OpenSSH 8.9p1 (SSH 2.0)` ; sur les ports web 80/3000/5000/8000/8080/8888, une requête `HEAD` lit l'en-tête `Server`),
  Risque (Élevé / Moyen / Faible pour Telnet, RDP, VNC, bases de données, SMB…) et Conseil.
- Versions : quand la bannière annonce un logiciel et sa version, elle est comparée à une courte liste de cas documentés
  (OpenSSH 8.5 à 9.7 : « regreSSHion » CVE-2024-6387 ; OpenSSH avant 7.4 ; Apache 2.4.49/2.4.50 : CVE-2021-41773 et CVE-2021-42013 ;
  Apache 2.2 et antérieur ; nginx avant 1.20.1 : CVE-2021-23017 ; IIS avant 10.0 ; vsftpd 2.3.4 : porte dérobée CVE-2011-2523 ;
  ProFTPD 1.3.5 et antérieur : CVE-2015-3306). Un cas reconnu relève le niveau de la colonne Risque et ajoute « Version : … » au Conseil.
  C'est un « à vérifier », pas une preuve : une bannière ne montre pas les correctifs qu'une distribution a rapportés sur une ancienne
  version, et les logiciels absents de la liste ne sont jamais signalés.
- Export : le bouton « Exporter en XML Nmap » enregistre le résultat au format XML de Nmap (`nmaprun`, version 1.05) : hôte, ports ouverts
  avec service, produit et version, bannière, et nombre de ports fermés ou sans réponse. Le fichier porte `scanner="multitool"` (il n'a pas
  été produit par Nmap) ; Zenmap, Metasploit (`db_import`) ou les outils d'inventaire sachant lire ce format peuvent l'importer.
- Comparaison : « Comparer avec le relevé précédent » (valable pour tous les outils) montre les ports apparus ou disparus depuis le
  scan précédent avec les mêmes réglages.
- Profils : à la place des numéros, `courants` (les ~45 services connus), `web`, `bases`, `admin`, combinables (`web, 22`).
- Durée : un scan complet des 65 535 ports est instantané sur sa propre machine, mais peut durer plusieurs minutes sur une machine
  qui ne répond pas (délai × ports ÷ 128 connexions simultanées) ; la barre d'avancement montre où l'on en est.
  Il n'y a pas encore de bouton pour annuler un traitement en cours.
- Windows : un port fermé y met jusqu'à ~2 s à refuser (le système réessaie la connexion). Avec un délai inférieur à 2 s, un port fermé
  apparaît donc « sans réponse » ; pour distinguer fermé et filtré, laissez un délai d'au moins 2 500 ms.

**Autorisation** : scanner un réseau ou une machine qui ne vous appartient pas peut être illégal. Pour toute adresse hors réseau privé
(hors 10.x, 172.16-31.x, 192.168.x, 127.x, 169.254.x), la case « J'ai l'autorisation… » doit être cochée, sinon le scan est refusé.

Le tableau des résultats (`Output::with_grid`) s'affiche en pleine largeur sous le formulaire ; « Copier le résultat » le copie
séparé par des tabulations, prêt à coller dans un tableur.

## Outils de diagnostic réseau

Six utilitaires dans `crates/utilities/src/modules/network_diagnostics/`, **sans droits administrateur**.

- **Informations sur ma connexion** : nom de la machine, passerelle (box ou routeur), serveurs DNS, adresse publique, et la liste des
  cartes réseau (adresse, masque, type : privée, publique, automatique, boucle locale). Passerelle lue dans `/proc/net/route`,
  `route print -4` (Windows) ou `route -n get default` (macOS) ; DNS dans `/etc/resolv.conf` ou par PowerShell
  (`Get-DnsClientServerAddress`). Le tableau indique la nature de chaque carte (Wi-Fi, filaire, VPN/tunnel, virtuelle, devinée d'après son nom), l'état de l'IPv6 et la présence probable d'un VPN. L'adresse publique interroge `api.ipify.org`, puis `ipwho.is` donne le fournisseur d'accès, l'ASN et la localisation approximative (celle de l'abonnement, pas de votre domicile) : la case est cochée par défaut, décochez-la pour ne
  contacter aucun site.
  Deux cases facultatives, décochées par défaut : **type de NAT** (envoie des requêtes STUN, RFC 5389, en UDP depuis un même port à `stun.l.google.com` et `stun.cloudflare.com` ; mêmes adresse et port pour les deux = NAT « à cône »,
  port qui change selon le serveur = NAT « symétrique », adresse de la machine reconnue = pas de NAT ; signale aussi le partage d'adresse par l'opérateur (CG-NAT, bloc 100.64.0.0/10), un port non conservé et une adresse STUN
  différente de l'adresse publique du service web, signe de VPN ou de proxy ; ne distingue pas cône complet, restreint et à port restreint, qui demandent un serveur STUN spécial) et **MTU du chemin** (taille maximale
  des paquets vers une machine au choix, 1.1.1.1 par défaut : `ping` du système avec interdiction de fragmenter, taille croissante puis dichotomie, en s'aidant de la MTU annoncée par le message d'erreur quand il en donne une ;
  donne la MTU, la taille utile maximale TCP (MSS) et ce que la valeur évoque : PPPoE 1492, 6in4 1480, WireGuard 1420, VPN, 4G/5G…, avec le réglage conseillé si elle est sous 1500). La mesure de MTU suppose une cible qui répond au ping.
- **Rapport complet de diagnostic** (`full_report`, famille Réseau, en tête de liste) : un clic enchaîne le diagnostic de connexion, les cartes et l'adresse publique, la position de cette adresse,
  le DNS, la latence (5 mesures, sans test de débit), la fiche de la machine, l'audit de sécurité, les ports en écoute et les voisins du réseau local. Le résultat commence par un **récapitulatif
  d'une ligne par section**, suivi du **détail complet** ; il s'exporte en PDF (ou CSV/JSON) pour le support. Aucune mesure nouvelle : il réutilise les autres outils avec leurs réglages les plus légers
  (ni débit, ni scan). Une section qui échoue (pas d'internet, droits manquants) est signalée « non disponible » et les autres continuent. Les tableaux longs sont tronqués à 25 lignes dans le détail.
- **Analyseur Wi-Fi** (`wifi_analyzer`, famille Réseau) : liste les réseaux visibles avec **signal** (% et dBm estimés), **qualité**, **canal**, **bande** (2,4 / 5 / 6 GHz), **sécurité**, norme (quand le système la donne) et adresse du point d'accès ;
  repère le réseau auquel on est connecté (▶), calcule l'**encombrement de son canal** (en 2,4 GHz les canaux distants de moins de 5 numéros se gênent) et **conseille le canal le moins chargé** dans chaque bande
  (1/6/11 en 2,4 GHz ; 36 à 48 en 5 GHz). Signale les réseaux ouverts. Sources : `nmcli` (Linux), `netsh wlan show networks mode=bssid` (Windows, libellés français ou anglais), `airport -s` (macOS ancien ; absent des macOS récents :
  l'outil le dit). **Vérifié** : lecture des trois formats et calculs sur des sorties d'exemple, et exécution réelle de bout en bout avec une fausse commande `nmcli`. **Non vérifié** : lecture d'une vraie carte Wi-Fi, et les parties Windows/macOS.
- **Moniteur de processus** (`process_monitor`, famille Système) : programmes les plus gourmands en mémoire ou en processeur (deux relevés à 1 s d'écart, `sysinfo`), **regroupés par nom** (processus, processeur rapporté à toute la machine, mémoire et part de la RAM, durée d'activité, PID), filtre par nom, 5 à 200 lignes. Résumé : charge du processeur, mémoire utilisée, nombre de processus. Lecture seule : aucun processus n'est arrêté. **Vérifié** : regroupement, tris, filtre, normalisation par cœur, et exécution réelle sur la machine de test.
- **Analyseur de liens et de courriels** (`link_analyzer`, famille Sécurité, v0.42.0) : repère les signes d'hameçonnage **sans visiter le lien ni rien envoyer** ; tout se déduit du texte collé.
  - **Mode lien** : protocole non chiffré, **identifiant avant « @ »** (`https://paypal.com@site-pirate.ru` : le vrai site est ce qui suit), **adresse IP** (y compris écrite en entier décimal, hexadécimal ou octal), **punycode** et noms **homographes** (alphabets latin, cyrillique et grec mélangés, ou lettres cyrilliques qui se lisent comme du latin ; lettres accentuées lues comme leur lettre de base), **noms qui imitent une marque** (même nom sous un autre domaine, une lettre de différence, chiffres à la place des lettres `paypa1`, `rn` pour `m`, nom de marque dans un sous-domaine ou accolé à d'autres mots), terminaisons très utilisées par les fraudeurs (`.top`, `.tk`…), **raccourcisseurs** de liens, hébergements gratuits, chaînes de sous-domaines, noms pleins de tirets, port inhabituel, **double extension** (`facture.pdf.exe`) ou fichier exécutable, paramètre de **redirection ouverte** (`?next=https://…`), caractères invisibles, liens « neutralisés » (`hxxps://exemple[.]com`, remis en forme). Le domaine principal est trouvé avec une courte liste de suffixes à deux niveaux (`co.uk`, `gouv.fr`…) et d'hébergements gratuits, pas avec la liste complète des suffixes publics. Une cinquantaine de marques (services en ligne, banques, transporteurs et administrations françaises) sont surveillées avec leurs domaines officiels : c'est un échantillon, pas une liste exhaustive. Les noms de marque qui sont aussi des mots courants (`orange`, `apple`, `steam`…) ne sont cherchés qu'en mot entier et donnent une simple alerte.
  - **Mode courriel** : coller les en-têtes complets (« Afficher l'original »). L'outil lit **SPF, DKIM, DMARC** (en-têtes `Authentication-Results` et `Received-SPF`), compare l'adresse **De**, **Répondre à** et **Return-Path** (et analyse les domaines différents comme des liens), repère un **nom affiché trompeur** (adresse d'un autre domaine, nom de marque avec une adresse qui n'est pas la sienne), les signatures DKIM d'un autre domaine, l'absence de `Date` ou de `Message-ID`, une date qui s'écarte de plus de deux jours du premier passage par un serveur, décode les mots encodés (`=?UTF-8?B?…?=`) et reconstitue le **chemin du message** (relais, adresses IP, dates) avec l'**adresse d'origine probable** (premier relais d'adresse publique).
  - Le **verdict** (très suspect / suspect / à vérifier / rien d'anormal) vient en premier, puis les constats du plus grave au plus anodin. « Rien d'anormal » ne prouve pas qu'un lien soit sûr : l'outil ne regarde que l'écriture, pas la page. Pour suivre les redirections, voir « En-têtes HTTP ».
  - **Vérifié** : tests unitaires sur des liens et des en-têtes d'exemple (vrais sites non accusés ; imitations, homographes, IP déguisées, double extension, SPF/DMARC en échec, nom affiché trompeur détectés ; dates et mots encodés recalculés avec Python) et application réelle (mode lien et mode courriel). **Non vérifié** : sur des messages réels de messageries variées (formats d'en-têtes très divers) ; les faux positifs/négatifs sont possibles.
- **Mot de passe compromis** (`pwned_password`, famille Sécurité) : calcule l'empreinte SHA-1 du mot de passe, envoie à `api.pwnedpasswords.com` **seulement ses 5 premiers caractères** (k-anonymat, en-tête `Add-Padding`), compare ici le reste aux ~800 empreintes reçues et indique le nombre de fuites. Donne aussi la longueur et une force théorique (maximum, d'après l'alphabet utilisé). Le champ est le premier de type « secret » (`FieldKind::Secret`) : saisie masquée, non conservée quand on change d'outil, absente de l'historique, des relevés et des PDF ; le résultat ne répète jamais le mot de passe. **Vérifié** : empreinte SHA-1 de référence, lecture des lignes (bourrage à 0 compris), requête contre un faux serveur (seul le préfixe est envoyé), erreurs 429 et 500. **Non vérifié** : le service réel (réseau bloqué dans l'environnement de test).
- **Comparateur de dossiers** (`folder_compare`, famille Fichiers) : compare deux dossiers par chemin relatif ; liste les fichiers présents d'un seul côté et ceux qui diffèrent (taille, date de modification, et avec l'option par défaut contenu comparé **octet par octet**, arrêt à la première différence). Les identiques sont comptés, non listés. Lecture seule ; liens et jonctions ignorés (même parcours que les autres outils disque) ; 3 000 différences affichées au plus. **Vérifié** : les cinq statuts, contenu différent à taille égale (y compris sur un gros fichier), mode taille + date, fichiers illisibles, dossiers identiques.
- **Éditeur du fichier hosts** (`hosts_editor`, famille Réseau) : lit le fichier `hosts` du système (Windows : `%SystemRoot%\System32\drivers\etc\hosts` ; Linux et macOS : `/etc/hosts`) et liste ses entrées (numéro de ligne, adresse, noms, commentaire, état). Boutons : **Ajouter** (adresse et noms validés, `0.0.0.0` pour bloquer un site), **Désactiver**, **Activer**, **Supprimer** les lignes cochées (confirmation). Seules les lignes touchées changent : commentaires, mise en forme, fins de ligne (`\n` ou `\r\n`) et BOM sont conservés. Une ligne désactivée devient un commentaire marqué `#MULTITOOL-OFF#` (les exemples en commentaire du fichier d'origine ne sont donc pas pris pour des entrées). Sûretés : copie `hosts.multitool-original` (avant la première modification, jamais écrasée) et `hosts.multitool-precedent` (avant la dernière) ; modification refusée si le fichier a changé depuis l'affichage ; fichier non UTF-8 refusé sans y toucher ; écriture par fichier temporaire renommé (écriture directe si le renommage est impossible). Alertes : site très connu (Google, Microsoft, PayPal, antivirus…) redirigé vers une adresse non locale (astuce de logiciels malveillants), et nom déjà défini plus haut avec une autre adresse de même famille (la première ligne l'emporte). Écrire demande les droits administrateur (message explicite sinon). **Vérifié** : analyse des lignes, fidélité de la réécriture (BOM, CRLF, sans saut final), validation des noms, désactiver puis activer = fichier identique, copies de sécurité, fichier modifié entre-temps, clés invalides, ajout et doublons, fichier absent, fichier non UTF-8 ; essai réel dans l'application (ajout, désactivation, réactivation, suppression avec confirmation). **Non vérifié** : l'écriture dans le vrai fichier `hosts` sous Windows (pas de Windows ici ; la logique est la même que sous Linux, testée sur des fichiers temporaires).
- **Journaux d'événements** (`event_viewer`, famille Système) : relit le journal du système (Windows : `Get-WinEvent` via PowerShell, journaux Système / Application / Sécurité ; Linux : `journalctl -o json`, journal entier, noyau ou authentification ; **pas de version macOS**, l'outil n'y est pas proposé). Réglages : gravité minimale (erreurs et critiques, avertissements, tout), période de 1 à 720 heures, mot recherché dans la source ou le message. Les messages identiques sont regroupés (dernière occurrence, nombre) et triés du plus fréquent au plus rare ; sans regroupement, liste chronologique. Le résumé donne les comptes par gravité et les sources les plus bavardes. Jusqu'à 5 000 événements lus et 1 000 lignes affichées ; messages ramenés à une ligne de 300 caractères ; heures en UTC. Lecture seule. Accès refusé au journal Sécurité (Windows) ou journal illisible (Linux, hors groupe `systemd-journal`) : message explicite. **Vérifié** : conversions de dates dans les deux sens (années bissextiles, avant 1970), lecture des lignes `journalctl` (priorités, messages binaires, lignes invalides) et de la sortie JSON de PowerShell (tableau, objet unique, vide, BOM, erreurs), filtres gravité / période / texte, regroupement, validation des entrées, absence d'injection dans le script PowerShell ; essai réel dans l'application sur un fichier d'exemple. **Non vérifié** : la lecture des vrais journaux (pas de Windows ni de journal systemd dans l'environnement de test).
- **Renommage en masse** (`bulk_rename`, famille Fichiers) : sept transformations (remplacer un texte, préfixe, suffixe, numérotation « nom 001 » qui repart dans chaque sous-dossier, minuscules, majuscules, nettoyage des accents/espaces/caractères interdits), filtre par extensions, sous-dossiers en option. Un **aperçu** (tableau à cocher) est toujours affiché ; le bouton « Renommer les fichiers cochés » applique exactement ce plan après avoir revérifié chaque fichier. Sont ignorés (décochés, avec la raison) : nom vide, trop long, caractère interdit, nom finissant par un point ou une espace, deux fichiers visant le même nom, nom déjà pris (même échange de noms entre deux fichiers : refusé par prudence). Jamais d'écrasement, jamais de dossier ni de lien renommé, 5 000 fichiers au plus. **Vérifié** : chaque transformation, conflits, numérotation par dossier, renommage réel, fichier apparu entre l'aperçu et le clic, erreurs de saisie. 
- **Rangement de dossier** (`folder_tidy`, famille Fichiers, v0.44.0) : range les fichiers d'un dossier (Téléchargements, Bureau…) dans des sous-dossiers **par type** (Images, Documents, Vidéos, Musique, Archives, Programmes, Autres, d'après l'extension), **par année** (« 2026 »), **par mois** (« 2026-12 ») de dernière modification, ou **par extension**. Filtre d'extensions et sous-dossiers en option (décochés par défaut : les fichiers d'un projet ou d'un logiciel seraient déplacés). Un **aperçu** (tableau à cocher) est toujours affiché ; « Ranger les fichiers cochés » applique exactement ce plan après avoir revérifié chaque fichier et demandé confirmation. Jamais d'écrasement : un nom déjà pris à destination, ou deux fichiers visant le même nom (à la casse près), sont ignorés (décochés, avec la raison). Jamais touchés : fichiers cachés (nom commençant par un point), `desktop.ini`, `Thumbs.db`, liens, dossiers ; la racine d'un disque est refusée. Les dates suivent l'**heure locale de l'ordinateur** (fuseau système lu par `jiff`) : un fichier modifié le 31 décembre à 23 h 30 UTC va dans « 2027 » à Paris. Après le rangement, le bouton **« Remettre les fichiers cochés à leur place »** annule (sans rien écraser, et en retirant les dossiers créés s'ils sont vides) ; il n'est disponible que tant que le résultat est affiché. 5 000 fichiers au plus par aperçu. **Vérifié** : 9 tests (familles d'extensions, aperçu → rangement → retour arrière, jamais d'écrasement, fichiers homonymes, années et mois selon le fuseau, extension, récursivité, fichier modifié entre l'aperçu et le clic, retour arrière bloqué par un occupant, erreurs de saisie) et l'application réelle (aperçu, confirmation, déplacement, retour arrière, fuseau local de Paris pris en compte). **Non vérifié** : la lecture du fuseau système sous Windows et macOS (testée sous Linux seulement), les dossiers synchronisés dans le nuage et les chemins très longs.
- **Comparateur de textes** (`text_diff`, famille Texte) : compare deux textes ligne par ligne (plus longue sous-suite commune), liste les lignes supprimées (−) et ajoutées (+) avec leur numéro et 2 lignes de contexte, résume les passages identiques, compte lignes identiques / modifiées / supprimées / ajoutées. Options : ignorer les espaces et les majuscules. 4 000 lignes au plus par texte. **Vérifié** : le script d'édition reconstruit exactement les deux textes, options, repli des passages longs, refus des textes trop longs.
- **Générateur de QR codes** (`qr_generator`, famille Texte, v0.40.0) : crée un code QR pour un texte ou une adresse web, une **connexion Wi-Fi** (`WIFI:T:WPA;S:nom;P:mot de passe;H:true;;`, les caractères spéciaux `\ ; , : "` sont protégés ; le mot de passe se saisit dans un champ masqué jamais enregistré et il est remplacé par des points dans le tableau et dans la description de l'image), une adresse **e-mail** (`mailto:`), un **téléphone** (`tel:`) ou une **position GPS** (`geo:`, latitude et longitude contrôlées, virgule ou point décimal). Quatre niveaux de correction d'erreurs (L 7 %, M 15 % par défaut, Q 25 %, H 30 %). Le code est calculé par la bibliothèque `qrcode`, dessiné par l'interface toujours en noir sur blanc (même en thème sombre) avec la marge de 4 modules exigée par les lecteurs, et décrit aux lecteurs d'écran. Le bouton **« Enregistrer l'image (SVG) »** écrit une image vectorielle ; « Exporter en PDF » passe par la fenêtre d'impression pour que l'image y figure. En ligne de commande, le code se dessine dans le terminal avec des demi-blocs Unicode (à lire sur fond sombre) et `--format svg` écrit le SVG. **Vérifié** : chaque code produit est relu par un décodeur indépendant (`rqrr`, dans les tests) pour le texte accentué, un long texte, les quatre niveaux, le Wi-Fi (avec caractères spéciaux), l'e-mail ; l'export SVG et l'application réelle (affichage, bouton, enregistrement du fichier) ont aussi été testés. **Non vérifié** : le scan avec un vrai téléphone, et le décodage par une application tierce autre que `rqrr`. Limite : environ 2 900 octets au plus (moins avec une forte correction).
- **Lecteur de QR codes** (`qr_reader`, famille Texte, v0.82.0) : lit les QR codes d'une **image** (PNG, JPEG, GIF, BMP, WebP ; photo, capture d'écran, affiche scannée) et explique leur contenu avant qu'on ne l'ouvre. Rien n'est ouvert ni envoyé, tout est lu sur la machine. **Lecture** : la bibliothèque `rqrr` (déjà utilisée par les tests du générateur) ; l'outil essaie l'image telle quelle, puis en couleurs inversées (code clair sur fond sombre), puis réduite (grandes photos) et agrandie (codes minuscules) ; les zones transparentes d'un PNG comptent pour du blanc ; plusieurs codes dans la même image sont tous listés avec leur emplacement en pixels ; les octets qui ne sont pas de l'UTF-8 sont lus comme de l'ISO-8859-1 (dit dans le résultat) ; limites : 100 Mo, 64 millions de pixels, QR codes classiques seulement (ni codes-barres ni « Micro QR »). **Explication du contenu** : adresse web (examinée **hors connexion** par le moteur de l'« Analyseur de liens et de courriels » : verdict, déguisements, `www.banque.fr@faux-site`, caractères invisibles…), connexion **Wi-Fi** (`WIFI:`), **e-mail** (`mailto:`, `MATMSG:`), **téléphone**, **SMS**, **position GPS** (`geo:`, coordonnées contrôlées), **carte de contact** (vCard et MECARD), **événement** de calendrier, **code d'authentification en deux étapes** (`otpauth://`, valeurs par défaut du format de Google Authenticator : SHA1, 6 chiffres, 30 s), **virement SEPA** (code EPC : bénéficiaire, IBAN, BIC, montant, motif, référence, avec **contrôle de l'IBAN** par la somme de contrôle modulo 97) et les liens dangereux (`javascript:`, `data:`, `file:`, `intent:`), signalés. **Secrets** : le mot de passe Wi-Fi et la clé d'authentification sont masqués, le contenu brut aussi, et le bouton « Copier » ne copie rien tant que la case « Afficher les secrets » n'est pas cochée. **Vérifié** : 22 tests (texte accentué, quatre niveaux de correction, très long contenu, lien piégé et lien normal, mot de passe masqué partout dans le résultat, code inversé, petit code dans une photo de 1 600 × 1 200 pixels, code de 2 pixels par module, JPEG, PNG transparent, octets ISO-8859-1, deux codes dans une image, erreurs claires, code abîmé, anglais sans lettre accentuée), les formats de contenu sur leurs exemples publiés (IBAN d'exemples de l'EPC, de la Finlande et de Wikimedia, exemples MECARD et `otpauth` des documentations), et huit codes fabriqués par une **autre bibliothèque** (`qrcode` en Python : lien, Wi-Fi, vCard, `otpauth`, EPC, e-mail, texte accentué) relus par l'outil réel en ligne de commande. **Non vérifié** : les photos réelles prises au téléphone (flou, reflets, perspective forte), les très grandes images (près de 64 millions de pixels) et les formats de contenu qui ne sont pas listés ci-dessus (ils s'affichent comme du texte).
- **Convertisseur de formats** (`format_converter`, famille Texte, v0.43.0) : convertit un contenu entre **JSON, YAML, CSV et XML** (16 combinaisons, y compris d'un format vers lui-même pour le remettre en forme ou le valider). « Détecter automatiquement » reconnaît le format (`<` = XML, `{` ou `[` = JSON, sinon YAML, sinon tableau CSV) ; un JSON invalide qui se lit comme du YAML (par exemple une virgule en trop) est converti avec une remarque qui le dit. Tout passe par une valeur intermédiaire qui **garde l'ordre des clés**. **CSV** (écrit à la main, norme RFC 4180) : guillemets, séparateur dans une cellule, retours à la ligne dans une cellule, BOM, séparateur deviné (« ; », « , », tabulation, « | ») ou imposé ; la première ligne donne les noms de colonnes (doublons et vides renommés `nom_2`, `colonne_3`). À la lecture, les nombres et booléens (`true`/`false`, `vrai`/`faux`) sont reconnus **seulement s'ils se réécrivent à l'identique** : « 007 », « 1.10 », « 1e5 », « +33612345678 », « 2026-12-25 » restent du texte (case décochable). À l'écriture il faut une liste d'objets, une liste de listes ou un objet ; les listes et objets imbriqués sont écrits en JSON dans la cellule (comptés dans une remarque) et les cellules commençant par `=`, `+`, `-` ou `@` sont signalées (un tableur pourrait les exécuter comme formules). **XML** (lu avec `quick-xml`, écrit à la main) : un attribut devient la clé `@nom`, le texte d'un élément qui a aussi des attributs ou des enfants devient `#text`, des éléments frères de même nom forment une liste, un élément vide devient `null` ; commentaires, déclaration et DOCTYPE sont ignorés, CDATA et références (`&lt;`, `&#233;`) sont lues, une entité inconnue est refusée (aucune entité externe n'est jamais chargée). À l'écriture, la clé unique d'un objet sert de racine, sinon la racine s'appelle `racine` et les éléments de liste `element` ; les noms de clés invalides (espaces, chiffre en tête) sont corrigés (`Date de naissance` → `Date_de_naissance`) et les caractères de contrôle interdits supprimés, le tout compté dans une remarque. **YAML** (bibliothèque `serde_norway`) : les commentaires sont perdus (comptés dans une remarque), les alias sont développés (avec la protection de la bibliothèque contre les « bombes »), les étiquettes `!tag` ignorées, les clés non textuelles (`1:`, `true:`) écrites en texte, `.inf` et `.nan` remplacés par `null` ; un texte à plusieurs documents (`---`) est refusé avec un message clair. Les erreurs de syntaxe donnent la ligne et la colonne, en français pour les cas courants du JSON. Le bouton « Copier le résultat » ne copie que le **contenu converti**, pas le récapitulatif (nouveau champ `Output.copy` du noyau). Option « sans retraits » pour JSON et XML. Limite : 5 Mo de texte, 200 niveaux d'imbrication. **Vérifié** : 23 tests unitaires (CSV : guillemets, BOM, séparateurs, colonnes en double, formules ; XML : attributs, listes, mélange texte/balises, CDATA, entités, documents mal formés, listes imbriquées, noms invalides ; YAML : alias, clés spéciales, étiquettes ; aller-retour CSV→JSON→CSV et XML→JSON→XML identiques) et l'application réelle (conversion XML→YAML, bouton Copier, messages d'erreur, avertissements CSV). **Non vérifié** : de très gros fichiers (près de 5 Mo) dans l'interface, et l'ouverture des CSV produits dans un vrai tableur.
- **Effaceur sécurisé de fichiers** (`secure_eraser`, famille Fichiers, v0.45.0) : **écrase puis supprime** un fichier, ou tous les fichiers d'un dossier, pour qu'un logiciel de récupération ne retrouve pas leur contenu. On choisit un fichier **ou** un dossier (jamais les deux) et 1, 3 ou 7 passages : des octets aléatoires (`getrandom`), puis des zéros au dernier passage quand il y en a plusieurs ; chaque passage est synchronisé sur le disque avant le suivant (sans cela le système pourrait n'écrire que le dernier). Le fichier est ensuite tronqué, son nom brouillé, puis supprimé (sans corbeille). Un **aperçu** (tableau à cocher, tout est coché) précède toujours l'effacement ; le bouton rouge « Effacer définitivement les fichiers cochés » demande une confirmation renforcée et revérifie chaque fichier au moment du clic (un fichier devenu dossier ou lien est ignoré, un chemin hors du dossier choisi aussi). Les dossiers devenus vides sont supprimés (option). **Garde-fous** : lien refusé ; racine d'un disque, dossier de premier niveau (`/home`, `C:\Users`), dossier système directement sous la racine (`/usr/lib`, `C:\Windows\System32`), **dossier personnel et dossier qui le contient** refusés ; les liens dans un dossier ne sont ni suivis ni effacés ; un fichier en lecture seule est effacé quand même ; un fichier utilisé par un programme est ignoré avec la raison. 5 000 fichiers au plus par aperçu. **Limite importante, rappelée dans l'outil** : sur un **SSD, une clé USB, un système de fichiers qui ne réécrit pas sur place (Btrfs, ZFS, APFS, ReFS), un dossier synchronisé dans le nuage ou un volume avec instantanés**, l'écrasement ne garantit pas la disparition des anciennes données ; il faut alors chiffrer le disque ou utiliser l'effacement du constructeur. **Vérifié** : 8 tests (écrasement de chaque octet et zéros au dernier passage sur 1, 3 et 7 passages, écrasement sur place d'un vrai fichier prouvé par un second nom sur le même contenu, fichiers vides et en lecture seule, aperçu puis effacement des seuls fichiers cochés, suppression des dossiers vides, fichier modifié entre l'aperçu et le clic, refus des cibles dangereuses, erreurs de saisie) et l'application réelle (refus de `/etc`, aperçu, bouton rouge, confirmation, fichier décoché conservé, dossiers vidés supprimés). **Non vérifié** : le comportement sur Windows et macOS (testé sous Linux, les tests tournent aussi sur Windows et macOS dans la CI), les fichiers compressés ou clairsemés NTFS, et l'impossibilité réelle de récupération (aucun logiciel de récupération n'a été essayé).
- **Archives zip** (`zip_archive`, famille Fichiers, v0.83.0) : trois modes, toujours précédés d'un **aperçu** qui n'écrit rien. **Voir le contenu** d'une archive .zip sans rien décompresser (nom, taille, taille compressée, date, remarque), avec un **verdict** et un résumé (nombre d'éléments, taille une fois extraite, taux de compression, éléments piégés, commentaire de l'archive). **Extraire** : tableau à cocher des éléments ; ceux qui sont refusés sont décochés avec la raison ; le bouton « Extraire les éléments cochés » demande une confirmation puis écrit, par défaut dans un sous-dossier au nom de l'archive. **Créer** une archive à partir d'un dossier : tableau des éléments de premier niveau (tous cochés), compression normale, rapide, maximale ou aucune, nom au choix, fichiers cachés en option ; l'archive est écrite dans un fichier provisoire renommé à la fin, puis **relue** pour vérifier qu'elle s'ouvre. **Protections à l'extraction** : chemin qui remonte (`../`, y compris avec des « \ » ou au milieu d'un chemin) ou chemin absolu (`/etc/…`, `C:\…`) refusé sur tous les systèmes (attaque « zip-slip ») ; noms interdits sous Windows (`CON`, `NUL`, `:` …) refusés sous Windows ; **liens symboliques jamais recréés** ; dossier de destination devenu un lien (le contenu irait ailleurs) refusé ; fichier existant jamais remplacé sauf demande expresse (alors avertissement, et jamais à travers un lien) ; fichier ouvert en création exclusive ; **taille annoncée vérifiée** (un fichier qui livre plus ou moins d'octets que prévu est refusé et supprimé, ce qui borne l'espace qu'une archive piégée peut remplir) ; somme de contrôle CRC vérifiée par la bibliothèque ; **espace libre** contrôlé avant d'écrire ; archive très petite qui s'étend à plus d'un gigaoctet avec un taux d'au moins 100 (« bombe de décompression ») signalée ; droits Unix rendus sans les bits spéciaux (setuid, setgid) ; dates des fichiers conservées. Limites : seul le format .zip est lu ; les éléments **chiffrés par mot de passe** ou compressés autrement qu'en Stored/Deflate (bzip2, LZMA, Zstandard…) sont signalés et laissés de côté ; 500 000 éléments au plus ; au-delà de 5 000 éléments, l'aperçu d'extraction regroupe les lignes par premier dossier. À la création, les liens et jonctions ne sont pas suivis, une archive existante n'est jamais remplacée (le nom devient « … (2).zip »), l'archive ne se range pas elle-même et le dossier de départ n'est pas prérempli (pour ne jamais compresser « Téléchargements » par mégarde). En ligne de commande, seul le mode « voir » et les aperçus sont disponibles (les actions sur les lignes cochées restent dans l'application). **Vérifié** : 45 tests dont des archives piégées fabriquées à la main (chemins `../`, absolus, avec « \ », lecteurs Windows, liens symboliques, taille truquée dans les deux sens, contenu corrompu, chiffrées, méthode inconnue, setuid), contre-épreuve en cassant volontairement trois protections (les tests échouent), création puis relecture puis extraction identique, application réelle (aperçu, confirmation, extraction de l'archive d'essai, dates et droits conservés, second passage sans rien remplacer, création relue par `unzip -t` et par Python `zipfile`). **Non vérifié** : les archives très volumineuses (supérieures à 4 Gio, format zip64, non essayées), les noms d'éléments en encodages anciens (CP437 selon les outils), Windows et macOS (les tests y tournent dans la CI, mais l'outil n'y a pas été essayé à la main).
- **Surveillance d'un dossier** (`folder_watch`, famille Fichiers, v0.84.0, surveillable en arrière-plan) : enregistre l'état d'un dossier comme **référence** (chemin relatif, taille, date de modification et, avec la méthode « contenu », **empreinte SHA-256** de chaque fichier), puis chaque comparaison liste ce qui a changé : **modifié**, **supprimé**, **ajouté**, **déplacé ou renommé** (un fichier supprimé et un fichier ajouté de même contenu), **illisible** (jamais pris pour une suppression). **Deux méthodes** : « contenu » (SHA-256, voit tout changement, même une date remise à l'identique ; une date qui change seule avec le même contenu n'est pas un changement) et « taille et date » (très rapide, ne relit rien, aveugle à un fichier trafiqué dont la taille et la date n'ont pas bougé ; peut comparer une référence enregistrée par contenu, pas l'inverse). **La comparaison ne modifie rien** (d'où le bouton « Surveiller… » : le mécanisme d'alertes en arrière-plan la refait à intervalle régulier et signale tout changement du tableau) ; la référence ne s'écrit ou ne se remplace que par le bouton « Enregistrer l'état actuel comme référence » / « Remplacer la référence par l'état actuel » (confirmation, avec le nombre de changements qui deviendront la normale). **Réglages enregistrés avec la référence** : fichiers cachés inclus ou non, noms à ignorer (nom exact de fichier ou de dossier sans tenir compte de la casse, ou « *.ext » ; un dossier ignoré n'est pas parcouru) ; à la comparaison, ce sont ceux de la référence qui servent, pour que changer une case du formulaire n'invente pas de changements. **Où est la référence** : par défaut dans le dossier de données (`folder-references/<nom du dossier>-<empreinte du chemin>.json`, `Multitool-data` en mode portable), ou dans le « Fichier de référence » choisi (une clé USB : plus difficile à falsifier) ; écriture atomique (fichier provisoire puis renommage) ; un fichier qui n'est pas une référence de Multitool n'est jamais écrasé (une référence abîmée peut l'être) ; un fichier de référence rangé dans le dossier surveillé n'est pas compté. Une référence faite pour un autre emplacement se compare quand même (chemins relatifs, avertissement). Liens, jonctions et dossiers vides ne sont pas suivis ; au plus 200 000 fichiers (au-delà l'outil **refuse**, car un relevé tronqué inventerait des suppressions) ; la racine d'un disque est refusée ; 5 000 changements affichés au plus. En ligne de commande, la comparaison fonctionne (utile dans une tâche planifiée) ; l'enregistrement de la référence se fait dans l'application. **Vérifié** : 29 tests (relevé, SHA-256 d'un fichier connu, fichiers cachés et noms ignorés, liens, aller-retour de la référence, fichier étranger ou binaire jamais écrasé, chaque sorte de changement, fichier trafiqué qui remet la même taille et la même date, date seule, doublons identiques, réglages de la référence, référence dans le dossier surveillé, référence copiée vers un autre emplacement, référence abîmée, plafond de fichiers, comparaison sans effet de bord et alerte « lignes » du moteur de surveillances), contre-épreuve en cassant volontairement quatre points (les tests échouent), et l'application réelle (enregistrement, quatre changements détectés, remplacement avec confirmation, « aucun changement » ensuite, bouton « Surveiller… » visible). **Non vérifié** : de très gros dossiers (200 000 fichiers, plusieurs gigaoctets : durée et mémoire non mesurées), les systèmes de fichiers à dates grossières (FAT, partages réseau), la surveillance réelle en arrière-plan sur plusieurs passages (seul le moteur d'alertes est testé), Windows et macOS à la main.
- **Testeur d'expressions régulières** (`regex_tester`, famille Texte) : motif + texte (2 Mo au plus) ; tableau des correspondances (ligne, position en octets, groupes numérotés et nommés), nombre total, remplacement facultatif (`$1`, `$2`…), options « ignorer les majuscules » et « plusieurs lignes ». Moteur `regex` de Rust : pas de références arrière ni de lookaround, mais exécution garantie en temps linéaire. 500 correspondances affichées au plus. **Vérifié** : groupes, groupes facultatifs, groupes nommés, remplacement, motifs invalides, limites.
- **Test de l'heure (NTP)** (`ntp_test`, famille Réseau) : interroge pool.ntp.org, Cloudflare, Google, Microsoft (et un serveur de votre choix) en SNTP (UDP 123, paquet de 48 octets écrit à la main), calcule l'**écart de l'horloge** de la machine
  (formule NTP, délai réseau retiré), l'écart **médian** et un verdict (exacte < 0,1 s ; gênante pour la 2FA et Kerberos au-delà d'1 s ; fausse au-delà de 30 s). Refuse les réponses « kiss-o'-death », non synchronisées ou qui ne répondent pas à la requête.
  **Vérifié** : calcul de l'écart contre un faux serveur NTP local (horloge décalée de 2,5 s retrouvée à 0,1 s près), refus, silence et paquets invalides. **Non vérifié** : serveurs publics réels (réseau bloqué dans l'environnement de test).
- **Test de fuite DNS et IP** (`leak_test`, famille Internet) : relève l'**adresse publique IPv4** et son réseau, l'**IPv6** publique s'il y en a une, et le **résolveur DNS réellement vu d'internet** pour chaque serveur DNS configuré
  (en l'interrogeant sur `whoami.akamai.net`, dont la réponse est l'adresse du résolveur), puis localise ces adresses (`ipwho.is`). Avec un **VPN** (carte tunnel détectée) : un résolveur sur un autre réseau que l'adresse publique
  est signalé « **Fuite DNS probable** », une IPv6 sortant par un autre réseau que l'IPv4 « **Fuite IPv6 probable** », avec la correction à faire. Sans VPN, il indique simplement qui voit vos requêtes DNS.
  **Vérifié** : le verdict sur des cas écrits à la main (fuite DNS, fuite IPv6, même réseau, sans internet). **Non vérifié** : les appels réels (`whoami.akamai.net`, `api6.ipify.org`, `ipwho.is`), impossibles depuis l'environnement de développement.
  Limite : la détection d'un VPN repose sur le nom des cartes réseau (tun, wg, ppp…).
- **Diagnostic réseau en un clic** (`diagnosis.rs`, ajouté à la demande de l'utilisateur) : teste dans l'ordre six maillons et conclut par le
  premier qui défaille, avec « À faire ». 1) adresse IP de la machine (une adresse 169.254.x.x = DHCP muet) ; 2) passerelle : connexion TCP
  de test sur 443, 80, 53, 22, où **un refus compte comme une réponse** (il prouve que la machine est là) ; sans réponse = « À surveiller », pas une panne,
  beaucoup de box ignorent ces tests ; 3) chaque serveur DNS de la machine, interrogé pour le site de test (distingue « ne répond pas » de
  « répond mais ne connaît pas le site ») ; 4) internet par adresse IP (1.1.1.1 et 8.8.8.8, port 443, sans DNS) ; 5) résolution et accès web du site de test ;
  6) qualité : 8 mesures TCP vers 1.1.1.1, « À surveiller » à partir de 10 % de pertes, 150 ms de moyenne ou 60 ms de gigue. Un maillon n'est
  testé que si les précédents fonctionnent (« Non testé » sinon). Lecture seule, sans droits administrateur. Seuils en constantes dans `diagnosis.rs`.
- **Test DNS** : demande l'adresse d'un nom de site à votre serveur (champ facultatif, ex. votre Pi-hole), aux DNS de la machine
  et à Cloudflare, Google, Quad9, OpenDNS, et compare réponses et temps. Un serveur qui répond `0.0.0.0` ou « inconnu » alors que
  les autres trouvent le site est signalé « Bloqué ». La requête DNS (UDP, type A) est écrite à la main, sans dépendance.
  Trois colonnes de contrôle par serveur : **Noms inexistants** (une requête sur un nom aléatoire doit répondre « introuvable » ; une adresse
  renvoyée est signalée « Détourné », typique des pages de pub de certains fournisseurs), **DNSSEC** (requête avec le bit DO sur
  `cloudflare.com` : « Vérifié » si le serveur valide les signatures, drapeau AD) et **DNS chiffré (DoT)** (le port TCP 853 est ouvert).
  Deux colonnes s'y ajoutent : **DNSSEC (signature invalide)** (on interroge `dnssec-failed.org`, dont la signature est fausse : un serveur qui
  répond « échec serveur » protège, un serveur qui donne une adresse ne vérifie rien) et **DNS sur HTTPS (DoH)** (requête RFC 8484 en GET, faite
  seulement pour Cloudflare, Google, Quad9 et OpenDNS, dont l'adresse DoH est connue). Les appels HTTPS réels ne sont pas testables hors
  ligne : la requête et la lecture de la réponse sont testées contre un faux serveur HTTP local.
- **Test de latence et de débit** (colonne « Gigue » = écart moyen entre deux mesures successives, ligne « Visioconférence » : latence < 100 ms, gigue < 30 ms et pertes < 1 % = oui ; jusqu'à 200 ms / 50 ms / 5 % = correct ; au-delà = difficile, avec le critère en cause) : connexions TCP (port 443) vers Cloudflare, Google DNS, Google, Wikipédia et un serveur de votre
  choix ; min, médiane, moyenne, max, instabilité, pertes, verdict et un « profil » (petit graphique en blocs des mesures successives, `·` = mesure perdue). Ce n'est pas un `ping` (qui demanderait des droits ou l'analyse d'une
  sortie traduite). Case facultative « débit descendant » : télécharge jusqu'à 25 Mo (15 s au plus) depuis Cloudflare et mesure en même temps la
  latence vers 1.1.1.1 : l'écart avec la latence au repos donne la note de **bufferbloat** (A à D). Case « débit montant » : envoie 8 Mo à
  Cloudflare (`speed.cloudflare.com/__up`).
  **Multi-flux** : le champ « Flux en parallèle pour les débits » (1 à 8, 1 par défaut) lance plusieurs téléchargements, ou plusieurs envois, en même temps (25 Mo et 8 Mo **par flux**). Le débit affiché est le cumul, suivi du débit de chaque flux et d'un avis sur leur répartition (équilibrés si le plus lent atteint 70 % du plus rapide). Un flux en échec est signalé sans annuler la mesure. La case « Comparer avec un seul flux d'abord » ajoute une mesure à un flux (8 s au plus) et la ligne « Gain du multi-flux » : × 1 = la bande passante limite ; × 1,6 ou plus = un seul flux ne remplit pas la ligne (latence élevée, fenêtre TCP trop petite ou serveur qui bride chaque connexion). Les adresses de mesure se remplacent par `MULTITOOL_SPEED_DOWN`, `MULTITOOL_SPEED_UP` et `MULTITOOL_SPEED_PROBE` (essais).
- **Traceroute** : carte du trajet (points numérotés reliés, colonne Position) qui s'ouvre sur la **Terre entière** et reste verrouillée à ses proportions (360° × 143° : jamais de marge ni rien au-delà des bords du monde, quel que soit le zoom ou la largeur de la fenêtre ; le bouton « Zoom sur le trajet » cadre les étapes à la demande), avec les mêmes villes, noms de pays et relief détaillé que la géolocalisation (les noms s'écartent des points numérotés), et colonnes Pays et Opérateur obtenues par ipwho.is pour les seules adresses publiques (délai global 6 s, absentes si le service ne répond pas). Enveloppe de `tracert` (Windows), `traceroute` ou `tracepath` (Linux, macOS). Seuls les nombres et adresses sont lus,
  donc la langue du système n'a pas d'importance. Le tableau ajoute le **nom** de chaque routeur (DNS inverse, 3 s au plus), sa **zone** (réseau local,
  opérateur CGNAT, internet) et l'**écart** de temps avec le saut précédent ; le plus gros saut (≥ 5 ms) est signalé. Le nom saisi ne peut jamais devenir une option de la commande.
- **Wake-on-LAN** : paquet magique (6 × `FF` puis 16 fois l'adresse MAC, envoyé 3 fois en UDP) vers l'adresse de diffusion et le port
  choisis (255.255.255.255 et 9 par défaut). Accepte `AA:BB:CC:DD:EE:FF`, `aa-bb-…`, `aabb.ccdd.eeff`. La machine doit avoir
  Wake-on-LAN activé (BIOS et carte réseau) ; l'outil ne peut pas savoir si elle a démarré.

Tests : lecteurs de passerelle et de DNS sur des sorties réelles des trois systèmes, requête DNS contre un faux serveur UDP (réponses
compressées, NXDOMAIN, silence, paquets étrangers ou tronqués), latence et débit contre des serveurs locaux, paquet magique reçu par
une vraie socket, lecture de lignes de `tracert`, `traceroute` et `tracepath`. Dans l'application réelle : un faux Pi-hole, un serveur
TCP et un récepteur Wake-on-LAN locaux. **Non vérifié ici** : les services externes (api.ipify.org, Cloudflare, DNS publics, pas
d'accès sortant depuis le poste de développement), `tracert` sous Windows et PowerShell pour les DNS.

## Capture de paquets en direct

`crates/utilities/src/modules/packet_capture/`. Écoute une carte réseau **en direct** (sans durée d'analyse : les paquets s'affichent au fil de l'eau)
et traduit chaque paquet en clair, comme Wireshark mais avec une phrase d'explication en français. Premier outil « en direct » de Multitool
(mécanisme décrit dans le [guide du développeur](developpement.md#utilitaires-en-direct)).

**Utilisation** : choisir l'interface. La liste reprend les **noms de `ncpa.cpl`** (« Wi-Fi », « Ethernet »…) suivis de l'adresse IPv4 ; la connexion qui sort sur internet est présélectionnée et placée en tête (sous Windows le nom est lu dans le registre, sinon via PowerShell ; les interfaces internes sans nom, comme les miniports WAN, sont rangées à la fin et libellées « (interne) »). Ensuite, éventuellement un *filtre de capture*
(syntaxe tcpdump, appliqué par le système avant même la lecture : `port 53`, `host 192.168.1.1`), puis « Démarrer l'écoute ».

- **Tableau en direct** : N°, temps depuis le début, source, destination, protocole, longueur, résumé. Une ligne se sélectionne à la souris ou
  aux flèches ↑ ↓ (Début / Fin) ; remonter à la molette met le défilement automatique en pause (case « Suivre le direct »).
- **Traduction** : sous le tableau, le paquet choisi est expliqué par une phrase (« 192.168.1.10 demande à 192.168.1.1 l'adresse du nom
  « example.com » »), suivie des couches décodées champ par champ, du texte lisible qu'il contient et des octets bruts (hexadécimal).
  Décodés : Ethernet, VLAN, ARP, IPv4, IPv6, ICMP / ICMPv6, TCP (poignée de main, fermeture, réinitialisation expliquées), UDP, DNS, DHCP,
  HTTP, TLS (le nom du site demandé, SNI, est lu dans la demande de connexion), SSH, QUIC. Un trafic HTTP en clair est signalé comme lisible par
  tout le monde sur le chemin ; les formulaires, mots de passe et jetons apparents sont repérés.
- **Filtre d'affichage** (champ au-dessus du tableau, Entrée pour appliquer) : `dns`, `tcp.port == 443`, `ip.addr == 192.168.1.0/24`,
  `src == 10.0.0.5`, `len > 1000`, `contient "google"`, avec `and`, `or`, `not` et parenthèses (aussi `&&`, `||`, `!`, et `et` / `ou` / `non`).
  Un filtre faux affiche une erreur en français et laisse l'écran intact.
- **Suivre le flux TCP** : dans le détail d'un paquet TCP, la section « Suivre le flux TCP » remet **toute la conversation** dans l'ordre à partir des paquets conservés : qui est le client et le serveur (l'auteur du premier SYN), le volume de chaque sens, puis ce que chaque côté a envoyé (retours à la ligne gardés, caractères de contrôle remplacés par « · »). Les retransmissions et recouvrements sont dédoublonnés, les numéros de séquence qui rebouclent sont gérés, un trou dû à des paquets non capturés est signalé par un repère « octet(s) absent(s) » et dans une ligne « Attention », un contenu TLS est annoncé comme chiffré, un contenu surtout binaire est signalé. Au plus 256 Kio gardés par sens, 6 000 caractères affichés ; fonctionne en IPv4 et IPv6 sur Ethernet, boucle locale et « Linux cooked ».
- **Synthèse** : volume, durée, débit, répartition par protocole, **conversations** (qui parle à qui, les 20 plus lourdes), **noms vus** (requêtes DNS, sites HTTP, noms TLS) et **anomalies détectées** : balayage de ports (au moins 15 ports d'une même machine visés par des demandes de connexion SYN d'une même source), balayage du réseau (au moins 20 machines privées sondées sur le même port), adresse IP annoncée par au moins deux adresses MAC dans des messages ARP (doublon d'adresse, passerelle redondante ou usurpation ARP ; les sondes ARP `0.0.0.0` sont ignorées) et identifiants envoyés en clair (commande FTP `PASS`, en-tête HTTP `Authorization: Basic`, sans jamais afficher le secret). Chaque constat est classé (Élevé, Moyen) et dit quelle explication innocente est possible : ce sont des indices, pas des preuves. Le décodage TLS (nom du site, version) et les statistiques par conversation existaient déjà ; la carte des destinations n'est pas faite.
- **Export** : `.pcap` (s'ouvre dans Wireshark ou tcpdump) et `.csv` (avec la phrase d'explication, séparateur « ; », ouvre bien dans Excel). Le filtre
  d'affichage s'applique à l'export.
- **Arrêter** garde les paquets consultables et exportables ; **Vider** repart de zéro ; **Fermer la capture** libère la carte. Changer d'outil ne
  coupe pas l'écoute : on retrouve le tableau au retour.

**Prérequis et droits** (voir [Installation](installation.md#capture-de-paquets-npcap-libpcap-et-droits)) : Npcap sous Windows, libpcap sous Linux
et macOS (déjà présent sur macOS), et le droit de lire la carte réseau. Multitool charge la bibliothèque à l'exécution : s'il n'y en a pas, l'outil
l'explique au lieu de planter.

**Limites** (volontaires ou non) :

- Seuls les **30 000 derniers paquets** sont gardés en mémoire (le compteur indique ce qui a été oublié) ; l'écran en affiche 2 000. Pour une
  capture de longue durée, filtrer à la capture ou exporter régulièrement.
- Un trafic très rapide peut dépasser la capacité de lecture : le système compte alors les paquets perdus, affichés dans la ligne d'état.
- **Pas de reconstitution de conversation TCP** (« Suivre le flux » de Wireshark) : chaque paquet est traduit seul, un message coupé en plusieurs
  paquets n'est donc lu que par morceaux.
- **Le trafic chiffré (HTTPS, SSH, QUIC) reste chiffré** : on voit qui parle à qui, le nom du site (SNI) et les volumes, jamais le contenu. Aucun
  déchiffrement n'est tenté. Les noms DNS chiffrés (DoH, DoT) ne sont pas visibles non plus.
- Sur un réseau commuté (cas courant), le « mode espion » ne montre pas le trafic des autres machines : seul le trafic de la carte écoutée (plus la
  diffusion) arrive. Le Wi-Fi sous Windows ne le permet souvent pas non plus.
- N'écouter que **son propre réseau ou un réseau dont on a l'autorisation** : intercepter le trafic d'autrui est illégal dans la plupart des pays.

**Vérifié** : 33 tests unitaires (décodage sur des paquets construits à la main, dont des paquets tronqués ou corrompus qui ne doivent jamais faire
planter ; filtre ; mémoire bornée et curseur ; export relu) ; une **vraie capture** sur l'interface `lo` avec du trafic généré (tests et essai de bout
en bout `e2e_capture.py` dans la vraie fenêtre : tableau, traduction, flèches, filtres valides et invalides, synthèse, exports, arrêt, retour sur l'outil,
fermeture) ; le `.pcap` exporté est relu sans erreur par `tcpdump`. **Non vérifié ici** : tout ce qui touche Windows (chargement de `wpcap.dll` de
Npcap, noms d'interfaces) et macOS (le code compile mais n'a jamais été lancé), la capture sur une vraie carte Wi-Fi ou Ethernet, et les débits élevés.

### Bande passante par application

`crates/utilities/src/modules/bandwidth_by_app/` (`mod.rs` : capture et rapport ; `attribution.rs` : rattachement et comptage, sans réseau). Écoute une carte **quelques secondes** (3 à 120, 15 par défaut) et dit **quel programme a envoyé et reçu combien**. Même moteur de capture que l'outil précédent (libpcap / Npcap, mêmes droits ; voir [Installation](installation.md#capture-de-paquets-npcap-libpcap-et-droits)), mais **sans mode espion** : seul le trafic de cette machine est compté, filtre « tcp or udp ».

- **Rattachement** : un paquet ne dit pas qui l'a émis. Chaque paquet est relié à sa connexion dans la table du système (la même source que « Ports en écoute » : `/proc` sous Linux, `netstat -ano` + `tasklist` sous Windows, `lsof` sous macOS) : une connexion établie se reconnaît à ses deux extrémités (deux connexions du même programme vers le même serveur restent distinctes), un port en écoute ou un socket UDP à son seul port local (les connexions acceptées par un serveur lui reviennent). La table est relue toutes les 2 secondes, **et tout de suite** quand une connexion inconnue apparaît (au plus tous les 300 ms, davantage si la lecture est lente) ; les relevés **s'additionnent**, si bien qu'une connexion fermée pendant la mesure reste attribuable. À la fin, un dernier relevé rattache **après coup** les octets déjà comptés comme « non attribués ».
- **Sens** : « envoyé » quand l'adresse source est celle de la machine (celles de la carte, de ses connexions et la boucle locale), « reçu » quand c'est la destination. Les échanges entre deux programmes de la machine (127.0.0.1) sont **laissés de côté** (ligne de synthèse « Échanges internes laissés de côté ») ; la case « Compter aussi les échanges entre programmes de cette machine » les compte, chaque programme pour son côté.
- **Octets** : couche IP (en-têtes compris), sans la trame Ethernet ni son bourrage. ICMP et ARP ne sont pas comptés. Un programme à plusieurs processus (navigateur) est **regroupé par nom** (« curl (5 processus) »).
- **Résultat** : synthèse (interface, durée, envoyé et reçu avec débit moyen, programmes vus, **part rattachée à un programme**), **carte proportionnelle** (surface = octets échangés, couleur = surtout reçu ou surtout envoyé), tableau trié du plus bavard au plus discret (envoyé, reçu, débits, paquets, connexions, correspondant principal, avec le bouton « ↗ » vers les autres outils). Les lignes spéciales : « (programme non lisible : droits administrateur nécessaires) » et « Non attribué (connexion trop brève ou inconnue) ». Les paquets perdus par le système (tampon plein) sont signalés : les chiffres sont alors un peu en dessous de la réalité.
- **Limites dites dans l'outil** : un VPN regroupe tout son trafic sous son propre nom (on voit le tunnel, pas son contenu) ; une connexion ouverte et refermée entre deux relevés peut rester non attribuée ; sous Windows, sans droits administrateur, les programmes des autres comptes sont « non lisibles ».
- **Vérifié** : 15 tests (deux connexions du même programme vers le même serveur, port en écoute, programme non lisible, boucle locale incluse ou non, rattachement tardif sans rien perdre ni compter deux fois, paquets d'autres machines, adresses distantes écrites de toutes les façons, relecture de la table pendant la mesure, erreur de lecture, unités françaises) ; **vraies captures** : sur `lo` avec un client et un serveur Python (noms distincts) : octets et paquets identiques des deux côtés et 100 % rattachés ; sur `eth0` avec cinq téléchargements de 2,4 Mo par `curl` : 11,8 Mo reçus, 5 connexions attribuées à `curl`, les connexions de fond d'autres programmes séparées ; essai dans la vraie fenêtre (interface, durée, case, progression, tableau, carte, texte alternatif, durée hors bornes refusée). **Non vérifié** : Windows (Npcap, `netstat`, noms de programmes), macOS (`lsof`), le Wi-Fi, les très hauts débits (en dessous, le tampon du système peut déborder : l'outil le signale).

## Outils réseau de l'informaticien

Six outils de la famille « Réseau », tous en lecture seule ; chacun est un fichier de `crates/utilities/src/modules/`.

- **Calculateur de sous-réseaux** (`subnet_calc`) : `192.168.1.10/24`, `10.0.0.1 255.255.0.0` (masque ou masque inverse) ou `2001:db8::/32`. Donne réseau, masque, diffusion,
  plage utilisable, nombre de machines, type d'adresse (privée, CGNAT, APIPA…) et sait **découper** en sous-réseaux (256 lignes affichées au plus), **répartir selon des besoins (VLSM)** (100, 50, 20 machines… servis du plus grand au plus petit, blocs alignés, IPv4) et **comparer** avec un autre réseau (identique, contenu, chevauchement, distinct ; IPv4 et IPv6). Calcul pur, hors connexion.
- **Fabricant d'une adresse MAC** (`mac_vendor`) : retrouve le constructeur dans la base officielle de l'IEEE **embarquée** (crate `oui-data`, fonctionne hors connexion ; la base date de
  la compilation) et repère les adresses aléatoires ou virtuelles, avec leur **origine probable** (Docker, QEMU/KVM, VirtualBox, VMware, Hyper-V, Wi-Fi privé) et les trois écritures (Windows `AA-BB-…`, Cisco `aabb.ccdd.eeff`). Accepte `aa:bb:cc…`, `aa-bb-cc…`, `aabb.ccdd.eeff` et un préfixe de 3 octets.
- **Requêtes DNS détaillées** (`dns_lookup`) : A, AAAA, MX, TXT, NS, CNAME, SOA, CAA et DNS inverse (saisir une IP), auprès du serveur de la machine ou d'un serveur choisi ; la case
  « Comparer » interroge en plus Cloudflare, Google, Quad9 et OpenDNS et dit si les réponses diffèrent (propagation). Repli TCP si la réponse UDP est tronquée. Le type **« Sécurité du courrier »** analyse MX, SPF (politique `-all`/`~all`, limite de 10 recherches), DMARC (`p=`, rapports) et DKIM (si un sélecteur est saisi) et donne un score en pourcentage. DNSSEC, DoT et DoH sont contrôlés par « Test DNS ».
- **Ports en écoute** (`listening_ports`) : ports ouverts avec le programme et le PID, et s'ils sont joignables depuis le réseau ou seulement depuis la machine. Linux : `/proc` (les programmes
  des autres comptes demandent root) ; Windows : `netstat -ano` + `tasklist` ; macOS : `lsof`.
  Colonnes **Risque** (Telnet, RDP, VNC, bases de données… quand ils écoutent sur le réseau, avec conseil) et **Chemin du programme** (Linux : `/proc/<pid>/exe`).
- **Port ouvert depuis Internet** (`internet_port_check`, v0.73.0) : « Ports en écoute » dit ce qui écoute sur la machine, cet outil dit **ce que voit un inconnu depuis l'extérieur** (la box, le pare-feu et l'opérateur comptent).
  Il demande au service gratuit **portchecker.io** (sans clé ni compte ; requête `POST https://portchecker.io/api/v1/query` avec l'adresse et la liste des ports) d'essayer de se connecter en TCP, puis croise la réponse avec les programmes qui écoutent ici.
  - **Adresse à tester** : vide = l'adresse publique de cette connexion (relevée par `api.ipify.org`, comme « Informations sur ma connexion »), ou l'adresse / le nom d'une machine à vous (un serveur loué). Les adresses **privées, locales, de documentation ou réservées** (192.168.x.x, 10.x, 127.x, 100.64.x.x du CGNAT, `fe80::`, `fd…`) et les noms locaux (`.local`, `.lan`, sans point…) sont refusés avant tout envoi, avec l'indication d'utiliser le « Scanner de ports » pour son réseau local.
  - **Ports à tester** : `22, 80, 443`, `8000-8010` ou un préréglage du scanner (`web`, `admin`…), **20 au plus** par essai (le service est gratuit : on ne le martèle pas ; au-delà, l'outil refuse en le disant). La case « Ajouter les ports en écoute sur cette machine » (cochée par défaut, adresse de cette connexion seulement) ajoute les ports TCP qui écoutent ailleurs que sur la boucle locale, les plus risqués d'abord (bureau à distance, VNC, bases de données…) ; ceux qui ne tiennent pas dans la limite sont comptés et signalés.
  - **Résultat** : un tableau (adresse testée, ports testés, joignables depuis Internet, fermés ou filtrés, service interrogé) puis une ligne par port, les ports joignables d'abord : *Depuis Internet* (OUVERT / fermé ou filtré / pas de réponse), *Sur cette machine* (écoute sur toutes les interfaces, sur une interface, en local seulement, rien n'écoute), *Programme* et un **avis** qui croise les deux vues : *exposé à Internet* (avec le risque et le conseil du port, p. ex. bureau à distance), *protégé* (un programme écoute mais Internet n'y accède pas), *ouvert alors que rien n'écoute ici* (redirection de port de la box vers un autre appareil), *fermé*. Un texte rappelle quoi faire d'un port ouvert, ou les causes d'un serveur attendu mais fermé (redirection de la box, pare-feu, **CGNAT**).
  - **Confidentialité et limites** : le service reçoit l'adresse testée et la liste des ports, rien d'autre (aucun nom de programme) ; seul **TCP** est testé ; un pare-feu qui ignore la demande ressemble à un port fermé (l'outil écrit « fermé ou filtré ») ; il n'est pas surveillable (pas de bouton « Surveiller » : il ne martèle pas un service tiers). Les programmes d'ici ne sont rapprochés que pour l'adresse de cette connexion.
  - **Vérifié** : 12 tests unitaires (réponse du service lue avec tolérance, erreurs 429 / 4xx / 5xx, requête réellement envoyée à un faux service local, adresses refusées et acceptées, plan de ports et limite, avis croisés) et un essai **dans la vraie fenêtre** avec de faux services (adresse publique et test de ports) et de vrais programmes à l'écoute sous des noms parlants : ports ajoutés, croisement, refus d'adresse privée, 25 ports refusés, refus du service. **Non essayé sur le vrai service** : la forme de la requête et de la réponse vient de la documentation publique et d'un rapport d'incident d'un autre projet ; si portchecker.io la change (il a déjà cessé d'accepter `GET`), l'outil le dit (« réponse inattendue ») au lieu de se tromper. Variables pour les essais : `MULTITOOL_PORTCHECK_URL` et `MULTITOOL_PUBLIC_IP_URL`.
- **Voisins réseau (ARP)** (`arp_neighbors`) : table ARP du système avec fabricant, adresses aléatoires et **adresses MAC en double** (signe possible d'usurpation ARP). La table ne contient
  que les machines contactées récemment ; la remplir avec le scanner de réseau. IPv4 seulement.
  Ajouts : la **passerelle** (votre box) est repérée et une colonne « Origine probable » reconnaît Docker, machines virtuelles et Wi-Fi privé.
  **Appareils connus** : un champ facultatif reçoit vos appareils (une adresse MAC par ligne, suivie d'un nom ; `#` pour un commentaire ; ligne invalide refusée en la citant). Une colonne « Appareil » donne le nom, ou **INCONNU** pour un voisin absent de la liste (les adresses de groupe ne comptent pas) ; le récapitulatif compte les inconnus et les appareils de la liste absents de la table. **Alerte passerelle** : si l'adresse MAC de votre box est aussi celle d'une autre IP, avertissement renforcé (usurpation ARP possible). Le doublon d'adresse IP (deux machines pour une IP) ne peut pas se lire dans la table ARP, qui ne garde qu'une MAC par IP ; il faudrait un sondage ARP actif, non fait. Les deux serveurs DHCP sont couverts par le « Détecteur de serveurs DHCP ». **Vérifié** : liste valide et invalide, inconnus, noms par défaut, multicast, passerelle partagée (passerelle injectée dans le test), résultats sans liste inchangés. Variable `MULTITOOL_ARP_FILE` : lit un fichier au format `/proc/net/arp` ou `arp -a` à la place de la vraie table (essais).
- **Boîte à outils d'encodage** (`encoding_toolbox`) : empreintes SHA-256 / SHA-512 / SHA-1 / MD5, Base64, hexadécimal, encodage d'URL, lecture d'un **jeton JWT** (signature non vérifiée, alerte si
  non signé), **empreinte d'une clé SSH publique** (SHA-256 et MD5) et conversion de dates Unix (UTC). Tout est calculé sur la machine.
  Ajouts : **UUID v4** (1 à 50, aléatoire système via `getrandom`), **CRC-32 / Adler-32**, CRC-32 dans les empreintes, et **vérification de signature JWT HS256** quand un secret est saisi (HMAC-SHA256 écrit à la main, testé avec le vecteur RFC 4231).
  - **Vérification de signature JWT avec une clé publique** (v0.39.0) : collez dans « Secret HMAC ou clé publique PEM » une clé publique (`BEGIN PUBLIC KEY`, `BEGIN RSA PUBLIC KEY`) ou un certificat ; sont gérés RS256/384/512, PS256/384/512, ES256 (P-256), ES384 (P-384) et EdDSA (Ed25519), via la bibliothèque `ring`. Le verdict est « VALIDE » ou « INVALIDE » ; une clé du mauvais type pour l'algorithme est expliquée (« RS256 demande une clé RSA… »), une **clé privée est refusée** sans être recopiée, et un jeton HS256 n'est jamais vérifié avec une clé publique (attaque par confusion d'algorithme). Les clés RSA doivent faire 2048 à 8192 bits. Testé avec des jetons et clés générés par OpenSSL 3 (RS256, PS256, ES256, ES384, EdDSA, certificat RSA, mauvaise clé, contenu falsifié).
  - **Fuseaux horaires** (v0.41.0) : opération « Fuseaux horaires ». Saisie : `[date] [heure] [fuseau d'origine] [→ fuseaux à afficher]`, par exemple `2026-12-25 14:30 Paris → Tokyo New York` ; dates `AAAA-MM-JJ` ou `JJ/MM/AAAA`, heures `14:30` ou `14h30`. Sans date : aujourd'hui ; sans heure : minuit ; sans fuseau d'origine : **UTC** ; sans destination : huit villes courantes ; vide ou `maintenant` : l'instant présent. Les fuseaux se donnent par nom de ville français ou anglais (Paris, Londres, New York, Tokyo, Pékin…), identifiant IANA (`America/Chicago`) ou décalage fixe (`UTC+2`, `-03:30`). Le résultat indique pour chaque fuseau la date, l'heure, le décalage, « heure d'été » le cas échéant, « lendemain / veille / +N jours » par rapport à la date d'origine, et l'horodatage Unix. Une heure qui n'existe pas (passage à l'heure d'été) ou existe deux fois (retour à l'heure d'hiver) est signalée. La base des fuseaux (IANA) est **intégrée** via la bibliothèque `jiff` : le résultat ne dépend pas de la machine, mais les règles futures d'un pays qui changerait d'heure ne seront connues qu'avec une nouvelle version de Multitool. Vérifié avec les dates de changement d'heure recoupées par Python (`zoneinfo`).
  - **Mots de passe aléatoires** (v0.39.0) : opération « Mots de passe aléatoires ». Dans « Texte », écrivez la longueur (8 à 128, 20 par défaut) puis le nombre (1 à 20, 5 par défaut), avec `simple` (sans symboles) et/ou `lisible` (sans `0 O 1 l I`). Tirage uniforme sans biais dans le générateur du système (`getrandom`, rejet des valeurs qui fausseraient la répartition), au moins un caractère de chaque famille. Le résultat donne l'entropie (longueur × log2 de la taille de l'alphabet) et le temps moyen de casse.
  - **Force d'un mot de passe** (v0.39.0) : à saisir dans un champ masqué qui n'est jamais enregistré (ni historique, ni profil). L'estimation cherche le chemin le moins coûteux pour deviner le mot de passe en combinant caractères isolés et motifs connus : répétitions, suites (`abcd`, `4321`), touches voisines AZERTY/QWERTY, années 1900-2099, mots courants (avec majuscules et substitutions `@`→a, `0`→o…), séparateurs et suites de lettres qui ressemblent à un mot. Elle affiche l'entropie « si tout était aléatoire », l'entropie estimée, une appréciation et deux durées (attaque hors ligne rapide à 10¹¹ essais/s, attaque en ligne à 100 essais/s). **Limites** : la liste de mots courants n'est qu'un échantillon et la détection de « mot » est heuristique (voyelles/consonnes) ; l'estimation est prudente mais approximative, et ne dit rien d'une éventuelle fuite (voir « Mot de passe compromis »). Les remarques décrivent la nature des motifs sans recopier le mot de passe.

**Vérifié** : tests unitaires (valeurs de référence connues pour les empreintes et le Base64 ; empreinte SSH recalculée indépendamment avec Python ; faux serveurs DNS locaux pour tous les types
d'enregistrements, la troncature et la comparaison ; un vrai port ouvert retrouvé avec son PID). **Non vérifié** : les lectures propres à Windows (`netstat`) et macOS (`lsof`) n'ont été testées que
sur des sorties écrites à la main, et la comparaison avec les serveurs publics n'a pas pu être essayée depuis cet environnement (pas d'accès DNS externe).

## Outils web, certificats et réseau en direct

Six outils ajoutés en 0.7.0, chacun dans un fichier de `crates/utilities/src/modules/`.

- **En-têtes HTTP et sécurité** (`http_headers`, famille Internet) : suit les redirections **une par une** (10 au plus), puis liste les en-têtes de la réponse finale et signale en français ce qui manque :
  HSTS (durée, 180 jours conseillés), Content-Security-Policy (et `unsafe-inline` / `unsafe-eval`), `X-Content-Type-Options`, protection contre l'intégration en cadre, `Referrer-Policy`,
  `Permissions-Policy`, en-têtes qui révèlent une version (`Server`, `X-Powered-By`) et attributs des cookies (`Secure`, `HttpOnly`, `SameSite`). Une seule requête GET par étape.
  Ajouts : **note de sécurité de A à F** (part des contrôles réussis), analyse de la politique CSP (jokers `*`, `data:`, `object-src` absent), CORS (`*` avec identifiants), et de la chaîne de redirections (http→https présent, retour https→http signalé).
  **Préchargement HSTS** : quand l'en-tête `Strict-Transport-Security` est présent, une ligne d'information (qui ne change pas la note, le préchargement étant facultatif et presque irréversible) dit s'il remplit les conditions de la liste intégrée aux navigateurs : `max-age` d'au moins 31 536 000 s (un an), `includeSubDomains` et `preload`. La case **« Vérifier aussi l'inscription à la liste de préchargement HSTS »** (désactivée par défaut) interroge en plus `hstspreload.org` (le nom de domaine sans `www.` lui est envoyé ; sans objet pour une adresse IP, un nom local ou une réponse en http://) et croise l'état (inscrit, en attente, non inscrit, refusé, retiré) avec l'en-tête : un domaine inscrit dont l'en-tête ne remplit plus les conditions est signalé « À améliorer » (risque de retrait). Si le service ne répond pas, l'outil continue et le dit dans le tableau.
- **Certificat TLS d'un serveur** (`tls_cert`, famille Sécurité) : se connecte à `hote:port` et lit la chaîne présentée **même si elle est invalide**. Dit si elle est de confiance (racines Mozilla
  embarquées, nom, dates), quand elle expire, quels noms elle couvre, qui l'a émise, clé, signature, empreinte SHA-256, protocole et suite négociés. Les erreurs sont traduites (expiré, émetteur inconnu,
  mauvais nom, certificat de serveur marqué CA:TRUE…). Fonctionne pour tout service TLS (443, 993, 8443…).
  La case **« Tester aussi les versions de TLS et les suites de chiffrement »** (un seul serveur, pas avec la surveillance) ouvre une soixantaine de connexions courtes (parallèles, 5 s au plus chacune) pour savoir **ce que le serveur accepte réellement** : chaque version de SSL 3.0 à TLS 1.3, puis chaque suite de chiffrement connue, une à la fois. Les suites sont classées **Fort / Correct / Faible / Dangereux** (RC4, DES, export, NULL, anonymes : dangereux ; 3DES, CBC, RSA statique, SHA-1 : faibles). Le résultat ajoute au tableau les versions acceptées, les versions abandonnées encore acceptées (SSL 3.0, TLS 1.0 et 1.1), le nombre de suites par niveau et une **évaluation** (Bonne / À améliorer / Mauvaise), puis, dans le texte, la liste des suites acceptées et des conseils (POODLE, RFC 8996, SWEET32, confidentialité persistante, TLS 1.3 absent). Le sondage envoie ses propres messages `ClientHello` sans jamais terminer la négociation ni envoyer de données ; un serveur qui ne répond pas à certains essais est signalé (« Essais sans réponse ») sans fausser l'évaluation. À réserver à vos serveurs ou à ceux dont vous avez l'accord.
  Le champ « Surveiller plusieurs serveurs » (un par ligne, 40 au plus) remplace le détail par un **tableau de surveillance** trié par date d'expiration (confiance, expiration, jours restants, émetteur, protocole) avec le nombre de certificats à renouveler sous 30 jours.
- **Whois / RDAP** (`whois_rdap`, famille Internet) : propriétaire, bureau d'enregistrement, dates (avec le temps restant avant l'expiration), statuts traduits, serveurs de noms et DNSSEC d'un
  domaine ; réseau, plage, pays et organisme d'une adresse IP ou d'un numéro d'AS (`AS15169`). Utilise **RDAP** (le successeur officiel de Whois, gratuit) via `rdap.org`, qui renvoie vers le registre
  compétent. Les registres masquent la plupart des données personnelles ; une extension sans service RDAP donne « aucun enregistrement ».
  Le champ « Surveiller plusieurs domaines » (un par ligne, 30 au plus) affiche un **tableau d'échéances** trié (expiration, jours restants, bureau d'enregistrement, DNSSEC).
- **Géolocalisation d'une adresse IP** (`ip_geolocation`, famille Internet) : une **carte du monde à plat avec une épingle rouge** (façon Google Maps) marque l'endroit. La carte est **zoomable** (boutons + et −, molette, double-clic, glisser pour se déplacer, flèches et `+` `-` `0` au clavier, « Zoom sur l'épingle », « Monde entier ») jusqu'à ×600 (0,6° de large, environ 60 km) ; l'épingle garde sa taille. **Trois niveaux de détail** : le monde entier avec les noms des pays et les grandes villes ; en s'approchant, davantage de villes (7 300 au total, **noms en français**, capitales en gras) ; sous 60° de large, le relief passe au **1:10 m** (côtes, lacs, frontières) et, sous 32°, les **limites des régions**. Les noms ne se recouvrent jamais, gardent la même taille à l'écran et s'écartent de l'épingle. La carte est intégrée (hors ligne, suit le thème clair/sombre/contraste ; `ui/js/geomap.js`, `geomap-data.js` pour le monde, `geomap-places.js` pour les noms, `geomap-detail.js` pour le relief fin, chargé seulement au premier zoom rapproché ; données Natural Earth, domaine public ; pas de rues : le lien OpenStreetMap donne le détail fin), puis le détail : pays (avec drapeau), région, ville approximative, code postal, coordonnées avec lien **OpenStreetMap**, fuseau horaire et heure locale,
  fournisseur d'accès, organisation, numéro d'AS et domaine. Saisissez une adresse IPv4/IPv6 publique ou un nom de site (résolu sur votre machine) ; **champ vide = l'adresse publique de votre propre connexion**.
  Les adresses privées, locales, CGNAT ou réservées sont refusées avec une explication (elles n'ont pas de position). Utilise le service gratuit `ipwho.is` (HTTPS) : l'adresse interrogée lui est transmise.
  La position est celle du point d'accès du fournisseur (précision ville ou région) et peut être fausse avec un VPN ou un réseau mobile. Dans les autres outils, le bouton « ↗ » d'une adresse IP propose « Géolocalisation IP ».
  **Mode par lot** : le champ « Plusieurs adresses, ou un journal à analyser » accepte une liste ou des lignes de journal (pare-feu, SSH, serveur web…) et remplace le champ de l'adresse unique. Les adresses IPv4 et IPv6 sont extraites du texte (avec ou sans port, entre crochets ou entre parenthèses ; horaires, adresses MAC et numéros de version ne sont pas pris pour des adresses), comptées, puis les adresses privées ou réservées sont écartées. Les **40 plus fréquentes** sont localisées, quatre requêtes à la fois ; si le service limite le débit (« Trop de demandes »), le lot s'arrête proprement et les adresses restantes sont marquées non interrogées. Résultat : une synthèse (adresses trouvées, ignorées, non interrogées, sans résultat, pays les plus fréquents pondérés par le nombre d'occurrences) et un tableau (adresse, occurrences, pays, région, ville, fournisseur, AS), exportable en CSV. Chaque adresse est transmise à `ipwho.is` : l'outil le rappelle, car un journal peut être confidentiel.
  **Type de réseau et analyse approfondie** (v0.74.0, `ip_geolocation/signals.rs`, idée A8) : une ligne « **Type de réseau** » est toujours ajoutée, sans service de plus : elle déduit du *nom* du fournisseur, de l'organisation et du domaine (mots entiers : « ovh » ne se trouve pas dans « novhost ») un **service VPN ou proxy connu** (NordVPN, Mullvad, Proton, mots « vpn » et « proxy »…) ou un **hébergeur / cloud / centre de données** (Amazon, Google LLC, Microsoft, OVH, Hetzner, DigitalOcean, Cloudflare, mots « hosting », « datacenter », « vps », « cloud »…) ; c'est une indication, pas une preuve (un VPN dont le réseau porte un autre nom passe inaperçu). Le mode par lot gagne la colonne « Type de réseau » et une ligne de synthèse. La case **« Analyse approfondie »** (une seule adresse, décochée par défaut parce qu'elle contacte d'autres services) lance trois contrôles **en parallèle**, tous **sans clé ni compte** :
  - **Sortie Tor** : liste officielle `https://check.torproject.org/torbulkexitlist` (une adresse par ligne) ; « OUI » si l'adresse y figure.
  - **Réputation** : listes noires DNS **Spamhaus ZEN, SpamCop et DroneBL**, interrogées avec le serveur DNS de la machine (nom = octets de l'adresse à l'envers suivis de la zone ; `NXDOMAIN` = non listée ; chiffres hexadécimaux à l'envers pour l'IPv6). Les codes de réponse sont expliqués (Spamhaus SBL, XBL, DROP ; DroneBL « proxy ouvert » ; SpamCop) ; la liste **PBL** de Spamhaus (plage d'abonnés grand public, normale pour une box) est signalée comme sans gravité ; les réponses `127.255.255.x` de Spamhaus (résolveur public refusé ou trop de demandes) ne sont **pas** prises pour une inscription et comptent comme « indisponible ».
  - **Deuxième source** : `ipinfo.io` (HTTPS, sans clé, avec la limite de débit de l'usage anonyme), comparée à `ipwho.is` : pays, réseau (AS) et **distance en km** entre les deux positions (formule de haversine) ; « sources d'accord » ou « en désaccord » ; adresse **anycast** signalée (la position n'est alors qu'un exemple).
  Le résultat ajoute les lignes « Sortie Tor », « Réputation : … », « Deuxième source », « Accord des deux sources » et « **Indices relevés** » (sortie Tor, VPN ou hébergeur, listée par…, positions contradictoires, anycast ; sinon « aucun signe… », avec le nombre de contrôles indisponibles). **Chaque contrôle peut échouer seul** : la ligne dit « indisponible » et pourquoi. Variables d'essai : `MULTITOOL_TOR_URL`, `MULTITOOL_GEO2_URL`, `MULTITOOL_DNSBL_SERVER`. **Vérifié** : 8 tests (noms de réseau, liste Tor, noms inversés IPv4 et IPv6, codes de réponse, **vrai serveur DNS factice** en UDP pour les trois listes dont un refus Spamhaus, deuxième source et comparaison, parcours complet des trois contrôles à travers de faux services, contrôles indisponibles). **Non essayé sur les vrais services** (Tor, ipinfo.io, listes noires) : formats pris dans leur documentation publique ; un format inattendu est dit tel quel. Être listé n'est pas une condamnation : une adresse partagée ou réattribuée peut l'être à tort.
- **Détecteur de serveurs DHCP** (`dhcp_check`, famille Réseau) : envoie un DHCPDISCOVER en diffusion et liste **tous** les serveurs qui répondent (adresse proposée, masque, passerelle, DNS, domaine, bail).
  Plusieurs serveurs différents = alerte ; la liste facultative des serveurs autorisés fait signaler les autres comme « NON AUTORISÉ ». **Aucun bail n'est pris** (pas de REQUEST). Il faut écouter le port UDP 68 :
  droits administrateur sous Linux et macOS ; le champ « adresse de cette machine » force l'interface testée.
- **Ping continu et route (MTR)** (`ping_monitor`, famille Réseau, en direct) : mesure en continu la perte, la latence (dernière, moyenne, min, max), la gigue et un historique en barres de 1 à 12 cibles. Le tableau reste immobile pendant les mesures (largeur de l'historique réservée, colonnes qui ne se rétrécissent jamais).
  Trois méthodes : connexion TCP (sans droits), ping système (la commande `ping` de la machine) et **route** : découverte des sauts avec `tracert` / `traceroute` puis ping de chaque saut, pour voir où la
  liaison se dégrade (un saut qui ne répond pas à l'ICMP mais dont les suivants répondent est normal). Export `.csv`.
  Colonnes **État** (En ligne / Instable / Hors ligne) et **Pannes** (nombre de séries d'au moins 3 pertes consécutives) ; la ligne d'état annonce les cibles hors ligne.
  **Alertes** : une cible qui passe hors ligne (3 pertes de suite) puis qui répond de nouveau déclenche toujours une alerte ; deux seuils facultatifs s'y ajoutent, « latence au-dessus de N ms » (trois mesures de suite
  au-dessus du seuil ; retour quand les trois suivantes repassent dessous, un mélange ne change rien) et « perte au-dessus de N % » (sur les 20 dernières mesures, au moins 10 pour juger). Une alerte n'est donnée qu'une fois
  par épisode, pas à chaque mesure. Chaque alerte s'ajoute à la liste « Alertes » au-dessus du tableau (annoncée aux lecteurs d'écran), compte dans la ligne d'état (« ⚠ N alerte(s) en cours ») et, **fenêtre au second plan**,
  est envoyée au système comme notification (Windows, macOS ; Linux avec un service de notifications actif ; la permission est demandée à la première alerte). La « Synthèse » donne les seuils, le journal des alertes et le SLA.
  **Courbe de latence** : un clic sur une cible ouvre son détail avec les 600 dernières mesures dessinées en courbe (mesures perdues en barres rouges, seuil en pointillés), les statistiques et la disponibilité par mois.
  **SLA mensuel** : pour chaque mois (UTC) et chaque cible, mesures, réponses, disponibilité (en %, trois décimales), pannes et latence moyenne ; bouton « Exporter le SLA mensuel .csv ». Avec un **dossier du SLA** choisi,
  les compteurs sont gardés dans `ping_sla.json` (écriture toutes les 30 s et à l'arrêt, un fichier illisible est refusé et jamais écrasé) et les mois s'additionnent d'une session à l'autre ; sans dossier, le SLA vit en mémoire
  jusqu'à la fermeture. « Vider » remet à zéro le tableau, les courbes et les alertes mais pas le SLA (supprimez le fichier pour le remettre à zéro).
- **Récepteur syslog** (`syslog_receiver`, famille Réseau, en direct) : écoute UDP **et** TCP (messages séparés par un saut de ligne ou précédés de leur longueur), comprend RFC 3164 et RFC 5424, et affiche
  gravité, facilité, hôte, programme et message ; le détail explique le message en français. Filtre : texte libre, `gravite:erreur` (erreur et plus grave), `hote:`, `programme:`, `source:`. Synthèse par
  gravité et par source, export `.csv` et `.log`. Le port 514 demande les droits administrateur sous Linux et macOS (prendre 5514 sinon). Mémoire limitée à 50 000 messages. Heures affichées en UTC.
  **Règles d'alerte** (champ « Règles d'alerte », une par ligne, avec la même syntaxe que le filtre : `gravite:erreur`, `Failed password`, `programme:sshd hote:routeur`, jusqu'à 20 ; lignes vides et `#` ignorés) :
  un message qui en déclenche une est marqué « ⚠ » dans le tableau, le détail cite les règles déclenchées, la ligne d'état compte les alertes depuis le début de l'écoute, la synthèse donne le nombre par règle
  et l'export `.csv` ajoute une colonne « Alertes ». **Enregistrement dans un dossier** (champ « Enregistrer aussi chaque message dans un dossier », vide = désactivé) : chaque message est ajouté à `syslog.log`
  (une ligne : date UTC ISO, source, message d'origine) ; à la taille choisie (10 Mo par défaut), le fichier devient `syslog.1.log`, les précédents sont décalés et `syslog.5.log` est supprimé, soit 5 fichiers conservés.
  Une erreur d'écriture (disque plein, dossier disparu) s'affiche dans la ligne d'état sans interrompre la réception. La synthèse liste aussi les **adresses IP publiques citées** dans les messages, les plus fréquentes
  d'abord, à coller dans la géolocalisation par lot. Règles et dossier sont vérifiés au démarrage : une règle fausse est citée dans l'erreur.
- **Testeur de messagerie** (`mail_tester`, famille Réseau, depuis 0.63.0) : contrôle la messagerie d'un domaine **sans envoyer le moindre message**. Saisie : un domaine (ou une adresse e-mail dont seule la
  partie après « @ » est gardée), le port (25 entre serveurs, 587 ou 465 pour l'envoi), un sélecteur DKIM facultatif, un serveur précis facultatif (`hote`, `hote:port`, `[ipv6]:port`, qui remplace les MX et
  rend le domaine facultatif) et un serveur DNS facultatif (celui de la machine par défaut).
  - **Côté domaine** (chaque ligne : Bon, À améliorer, Problème ou Info) : serveurs **MX** (un seul = pas de secours, MX nul reconnu), **SPF** (`-all`, `~all`, nombre de recherches DNS), **DMARC** (`p=`, rapports),
    **DKIM** (si le sélecteur est donné : clé présente, longueur), **MTA-STS** (l'enregistrement `_mta-sts` **et** la politique téléchargée sur `https://mta-sts.<domaine>/.well-known/mta-sts.txt`, sans suivre de
    redirection : mode, durée, et surtout que les MX du domaine y figurent), **TLS-RPT** (rapports de chiffrement ; son absence n'est signalée que si MTA-STS est en place).
  - **Côté serveur** (quatre MX au plus, contactés en parallèle ; toutes les adresses d'un MX sont essayées) : **connexion** (durée), **bannière** (code 220, version de logiciel révélée), **dialogue** `EHLO`,
    **chiffrement** (STARTTLS proposé et négocié, ou TLS direct sur 465), **version de TLS**, **certificat** (confiance avec les racines Mozilla embarquées, nom, émetteur, avec le même vérificateur que « Certificat
    TLS d'un serveur ») et **échéance** (à améliorer à 30 jours ou moins, problème à 14 jours ou moins), **authentification** (PLAIN ou LOGIN annoncés avant STARTTLS = à améliorer : ne les annoncer qu'après), taille maximale et extensions annoncées, **DNS inverse** (PTR, avec
    le contrôle « aller-retour » : le nom retrouvé redonne-t-il l'adresse ?). Un certificat non vérifié est « À améliorer » sur le port 25 (les serveurs entre eux le tolèrent encore) mais « Problème » sur 587
    et 465 (les logiciels de messagerie le refusent). Une connexion impossible est un constat, pas une erreur ; le port 25 bloqué en sortie (cas fréquent chez les fournisseurs d'accès) est expliqué.
  - Un **score** global (pourcentage de points : Bon = 1, À améliorer = 0,5, Problème = 0 ; les lignes Info ne comptent pas) résume le tableau. Le dialogue s'arrête **avant `MAIL FROM`** : ni relais ouvert, ni boîtes
    aux lettres ne sont testés, volontairement (ce serait intrusif). À n'utiliser que sur ses propres serveurs ou avec l'accord de leur responsable.
  - **Vérifié** : tests unitaires (faux serveurs SMTP avec STARTTLS et TLS direct et certificats générés, faux DNS UDP, faux serveur HTTP pour MTA-STS) puis essai dans la vraie fenêtre avec un faux DNS, un faux
    serveur SMTP sur le port 25 et une politique MTA-STS locale (variable `MULTITOOL_MTA_STS_URL`, réservée aux essais). **Non vérifié** : un vrai serveur de messagerie public (pas d'accès réseau externe dans
    l'environnement de développement, et le port 25 y est de toute façon bloqué en sortie) ; Windows et macOS (le code n'a aucune partie propre à un système).
- **Client SNMP** (`snmp_client`, famille Réseau, depuis 0.64.0) : interroge une imprimante, un commutateur, un routeur, un NAS ou une borne Wi-Fi **en lecture seule** (SNMP v1 ou v2c ; **v3 n'est pas pris en charge**).
  Saisie : l'équipement (nom ou adresse), la communauté (champ masqué, jamais gardé dans l'historique ni dans les profils ; vide = `public`), la version, le port UDP (161) et ce qu'il faut lire :
  - **Fiche de l'équipement** : nom, description, **fabricant** (déduit du numéro d'entreprise de `sysObjectID`, une trentaine de marques), rôle probable (couches de `sysServices`), emplacement, contact, durée de
    fonctionnement, nombre d'interfaces, matériel déclaré (`hrDeviceDescr`), numéro de série. Pour une **imprimante** (Printer-MIB) : pages imprimées et **niveau de chaque fourniture** (pourcentage, « niveau correct »,
    « inconnu », « VIDE », avertissement sous 10 %).
  - **Interfaces réseau** : index, nom court, alias, type, vitesse, état (actif, inactif, désactivée par l'administrateur), octets reçus et émis (compteurs 64 bits quand l'équipement les fournit), erreurs ; résumé
    (actives, désactivées, avec erreurs). Les compteurs sont cumulés depuis le démarrage : on relance la lecture pour mesurer un débit.
  - **Parcourir une branche** (`snmpwalk`, 500 lignes au plus, `GETBULK` en v2c et `GETNEXT` en v1, avec garde-fou contre les agents qui bouclent) et **lire des objets précis** (`snmpget`, 60 au plus) : OID numériques
    ou noms connus (`system`, `ifTable`, `sysName.0`, `hrDeviceDescr`…), valeurs lisibles (durées, adresses MAC, types et états d'interface, débits).
  - Sans réponse, le message liste les causes probables (adresse, SNMP désactivé, pare-feu UDP 161, version, communauté : un agent se tait quand elle est fausse). L'outil n'écrit rien (aucun `SET`) et ne cherche
    pas à deviner une communauté. SNMP v1 et v2c envoient la communauté **en clair** : à n'utiliser que sur un réseau de confiance (dit dans l'outil).
  - **Vérifié** : tests unitaires (encodage BER comparé à un message connu, paquets tronqués ou altérés, faux agent avec `GET`/`GETNEXT`/`GETBULK`, nouvelles tentatives, réponses parasites, `tooBig`), puis essai dans
    la vraie fenêtre contre **un agent écrit à part en Python** (code différent de celui de l'outil, ce qui contrôle l'encodage dans les deux sens) : imprimante, commutateur, v1 et v2c. **Non vérifié** : un vrai équipement
    (pas de réseau local ici, ni `snmpd`) ; Windows et macOS (aucune partie propre à un système).
- **Découverte d'appareils (mDNS / UPnP)** (`service_discovery`, famille Réseau, depuis 0.66.0) : liste ce qui s'annonce sur le réseau local (imprimantes, TV, enceintes, box, NAS, ordinateurs, objets connectés).
  Saisie : les protocoles (mDNS et UPnP, ou un seul), la durée d'écoute (4 s par défaut, 1 à 15 ; l'écoute s'arrête d'elle-même quand plus rien n'arrive) et la lecture de la fiche des appareils UPnP.
  - **mDNS / DNS-SD** (Bonjour, Avahi) : question multicast `224.0.0.251:5353` envoyée depuis un port quelconque sur **chaque carte réseau** (les appareils répondent alors en direct, RFC 6762 §6.7). L'outil demande d'abord la
    liste des types de service du réseau, puis les appareils de chaque type, puis, si la réponse ne les contenait pas, leur port, leur texte (`TXT`) et leur adresse. Les types connus ont un nom français
    (`_ipp._tcp` → « Imprimante (IPP) », `_airplay._tcp`, `_googlecast._tcp`, `_smb._tcp`, `_hap._tcp`, `_ssh._tcp`… une soixantaine) ; les autres gardent leur nom technique. Détails tirés du texte :
    modèle, fabricant, nom, version, page d'administration.
  - **UPnP / SSDP** : appel `M-SEARCH` (`ssdp:all` et `upnp:rootdevice`) vers `239.255.255.250:1900`. Les réponses sont réunies par appareil, puis la fiche XML de chacun (nom, fabricant, modèle, type, page de présentation)
    est lue — **uniquement** si son adresse est en `http://`, sur la machine qui a répondu et à une adresse locale (privée, locale au lien ou boucle locale) : un paquet reçu ne peut pas faire contacter un autre hôte ou
    Internet. Aucun proxy, 2 s et 128 Kio au plus par fiche.
  - **Tableau** : adresse, nom, type, détails, port, protocole, trié par adresse ; résumé (services, appareils, machines distinctes, cartes interrogées). Sans résultat, le texte explique les causes (autre réseau, VLAN,
    VPN, isolation des clients Wi-Fi, pare-feu, appareils en veille). Aucune connexion n'est ouverte vers les services trouvés.
  - Limites : seules les machines du **même réseau local** répondent (le multicast ne traverse pas les routeurs) ; IPv4 seulement (les adresses IPv6 annoncées sont lues, mais l'appel part en IPv4) ; l'outil n'écoute pas les
    annonces spontanées (port 5353 partagé), il interroge.
  - **Vérifié** : tests unitaires (lecture des messages avec pointeurs de compression, paquets tronqués ou altérés, boucles de pointeurs, déroulement par types / instances / compléments, règles de sécurité sur l'adresse des
    fiches, XML tronqué), essai de bout en bout avec de faux appareils en Rust puis dans la vraie fenêtre contre **des faux appareils écrits à part en Python** (autre code, paquets compressés autrement) : imprimante, Apple TV,
    Chromecast, NAS, lampe HomeKit, box, télévision, serveur multimédia. Dans le bac à sable, une vraie écoute n'a rien trouvé (aucun appareil réel). **Non vérifié** : de vrais appareils, Windows et macOS (le choix de la carte
    d'envoi du multicast y est fait par `IP_MULTICAST_IF`, comme sous Linux).

**Vérifié** : tests unitaires (faux serveurs HTTP, TLS avec certificats générés, RDAP, DHCP et syslog sur la boucle locale) et essai de bout en bout dans la vraie fenêtre pour les six outils
(l'empreinte du certificat est identique à celle d'`openssl`). **Non vérifié** : Windows et macOS pour DHCP (port 68), `ping`, `tracert` et `traceroute` (seules leurs sorties écrites à la main sont testées,
`ping` et `traceroute` n'existent pas dans l'environnement de test) ; Whois / RDAP n'a pu être essayé que sur des réponses écrites à la main (pas d'accès internet dans l'environnement de test) ; l'écoute de
Windows du port 68 peut être refusée si un autre programme l'occupe sans le partager.

## Outils disque

Quatre utilitaires dans `crates/utilities/src/modules/disk_tools/`, **sans droits administrateur**. Ils partagent `walk.rs`, un parcours
de dossiers qui **ne suit jamais les liens symboliques ni les jonctions** (pas de boucle, pas de sortie du dossier choisi).

- **Vérificateur d'intégrité de fichier** : champ « fichier » (saisie + « Parcourir… »), calcule SHA-256, SHA-1 et MD5 par blocs
  (barre de progression). Si vous collez l'empreinte publiée par le site, le verdict est « IDENTIQUE » ou « DIFFÉRENT » (l'algorithme est
  reconnu à la longueur ; espaces et majuscules ignorés).
  Ajouts : empreinte **SHA-512** et vérification par **fichier de sommes** (`SHA256SUMS`, `*.sha256`, format BSD) : la ligne portant le nom du fichier choisi est retrouvée et comparée.
- **Analyseur d'espace disque** : taille de chaque sous-dossier et des fichiers directs, du plus gros au plus petit, et les 10 plus gros
  fichiers. Boutons : « Ouvrir le dossier coché », « Dossier parent », « Actualiser ».
  Ajouts : **répartition par type de fichier** (vidéos, images, archives, documents…) et liste des **gros fichiers (plus de 100 Mo) non modifiés depuis plus d'un an**.
  **Carte en rectangles (treemap)** au-dessus du tableau : un rectangle par sous-dossier ou fichier, de surface proportionnelle à sa taille, avec le contenu de chaque dossier à l'intérieur (les 10 plus gros éléments, le reste regroupé ; 30 rectangles au plus au premier niveau). La couleur est le type de fichier dominant (légende sous la carte) ; le nom, la taille, la part et le type sont aussi écrits dans le rectangle et dans son infobulle. **Cliquer sur un dossier** (ou le choisir au clavier avec Tab puis Entrée) l'ouvre, comme « Ouvrir le dossier coché ». Pas de carte pour un dossier vide. Dessin dans `ui/js/treemap.js`.
- **Nettoyeur de fichiers temporaires** : emplacements fixes par système, cochés ou non selon le risque. Windows : `%TEMP%`,
  `Windows\Temp`, **Éléments récents** (`%APPDATA%\Microsoft\Windows\Recent` : raccourcis des fichiers récents, jamais les fichiers d'origine), miniatures, cache internet, rapports d'erreurs (cochés) ; caches de Chrome, Edge et Firefox (non cochés, à
  fermer avant). Linux : `/tmp` et miniatures (cochés), `~/.cache` (non coché). macOS : journaux (coché), `~/Library/Caches` (non coché).
  Ne retient que les **fichiers ordinaires modifiés il y a plus de N heures** (24 par défaut) : un fichier récent n'est jamais touché.
  Le nom des emplacements vient d'une liste fermée, jamais de la saisie. `%TEMP%`, `Windows\Temp`, `Recent` et `/tmp` restent **toujours listés** (à 0 fichier s'ils sont trop récents). **Avant l'analyse**, si un dossier protégé
  (`Windows\Temp`) est présent et que Multitool n'est pas administrateur, une fenêtre propose « Relancer en administrateur » (demande UAC), « Continuer sans »
  ou « Annuler ». **À la suppression**, la confirmation rappelle l'avertissement de chaque dossier sensible coché. Bilan en octets libérés.
  **Nettoyage planifié** : la vue « Surveillances » peut lancer ce nettoyage toute seule (tous les jours, semaines ou mois ; seulement les emplacements cochés d'office, hors « Éléments récents », et les fichiers plus anciens que 1, 3, 7 ou 30 jours). Détail : [Utilisation](utilisation.md#nettoyage-planifié-des-fichiers-temporaires).
- **Détecteur de doublons** : regroupe par taille, puis par empreinte des 64 premiers Kio, puis par empreinte complète (SHA-256).
  Vous cochez les copies à supprimer ; **la dernière copie d'un contenu n'est jamais supprimée** : à la suppression, chaque fichier
  est recalculé et il doit exister un autre fichier identique non supprimé, sinon il est épargné et signalé.
  **Mode « images semblables »** (champ « Que chercher ? ») : retrouve la même photo redimensionnée, recompressée ou légèrement retouchée (JPEG, PNG, GIF, BMP, WebP) grâce à une **empreinte visuelle** (réduction en 17 × 17 zones de gris et comparaison des contrastes entre zones voisines). Trois sensibilités : stricte (même image redimensionnée ou recompressée), normale (luminosité, contraste, petit recadrage), large (même scène, cadrage voisin : à vérifier de près). Chaque groupe commence par la plus grande image ; le tableau donne dimensions, taille, date et ressemblance. **Rien n'est coché d'avance**, et à la suppression une image n'est supprimée que si elle est inchangée depuis l'analyse et qu'une autre image du groupe est toujours là (en cochant tout, la plus grande reste). Limites : une image tournée ou retournée n'est pas reconnue (la rotation EXIF n'est pas appliquée), une image presque uniforme n'est pas comparée, 20 000 images au plus. Code : `disk_tools/image_hash.rs`.

Tests : empreintes connues (`abc`, fichier vide), verdicts, tailles agrégées et liens ignorés, fichiers récents épargnés,
emplacements hors liste refusés, doublons (contenus voisins mais différents, copie modifiée entre l'analyse et la suppression,
« tout cocher » qui laisse un exemplaire). Dans l'application réelle (`e2e_disk.py`) : parcours complet des quatre outils.
**Non vérifié ici** : les emplacements réels de Windows et de macOS (seul Linux a été exercé).

## Audit de sécurité

`crates/utilities/src/modules/security_audit/`. Contrôle la configuration de la machine **en lecture seule** : rien n'est modifié,
rien n'est envoyé sur internet. Chaque point faible est affiché avec sa gravité (Critique, Élevée, Moyenne, Faible), un constat et
**la marche à suivre pour le corriger** ; l'outil ne corrige rien lui-même, pour qu'aucun réglage ne change sans que vous le décidiez.
Résultat exportable en PDF. Case « Afficher aussi les contrôles réussis ».

Le rapport donne un **score de sécurité sur 100** (critique −20, élevée −10, moyenne −4, faible −1) avec une note A à E, et les trois premières corrections à faire. Le bouton « Comparer » montre l'évolution entre deux audits.

- **Windows, contrôles de base** (un script PowerShell en lecture seule, `windows.rs`) : protection en temps réel et définitions de Defender, pare-feu
  (domaine, privé, public), UAC, SMBv1, Bureau à distance et NLA, compte Invité, ouverture de session automatique, Secure Boot, âge de
  la dernière mise à jour, BitLocker.
- **Windows, contrôles avancés** (second script PowerShell, `windows_deep.rs`) :
  - *Durcissement* : SmartScreen, protection LSA, WDigest (mots de passe en clair en mémoire), Credential Guard, macros Word et Excel, PowerShell 2.0, journalisation des scripts PowerShell, signature SMB, LLMNR, NetBIOS, service Journal d'événements.
  - *Persistance et programmes suspects* : clés `Run`/`RunOnce`, dossiers Démarrage, tâches planifiées hors Microsoft, services hors dossiers Windows / Program Files, exécutables et faux « documents » (double extension) dans Temp, Public et AppData\Roaming, exclusions de Defender dangereuses, abonnements WMI permanents, extensions Chrome / Edge trop permissives. Une entrée est jugée suspecte sur ce qu'elle *fait* (commande encodée, téléchargement, exécution cachée, lancement depuis un dossier temporaire), pas sur son seul nom.
  - *Comptes* : administrateurs locaux, comptes actifs sans mot de passe obligatoire, mots de passe qui n'expirent jamais.
  - *Réseau* : dossiers partagés (et partages ouverts à « Tout le monde » en contrôle total), programmes à l'écoute sur toutes les interfaces, Wi-Fi mémorisés en WEP ou ouverts, proxy et script de configuration automatique, serveurs DNS inhabituels.
- **Linux, contrôles de base** (`linux.rs`) : ASLR, pare-feu (ufw, firewalld), SSH (connexion root, mots de passe, y compris `sshd_config.d`), comptes
  sans mot de passe, droits de `/etc/shadow` et `/etc/passwd`, redémarrage en attente.
- **Linux, contrôles avancés** (`linux_deep.rs`) : réglages `sysctl` réseau et noyau (SYN cookies, redirections, rp_filter, kptr_restrict, liens protégés…), `ip_forward`, `ptrace_scope`, AppArmor / SELinux, règles `sudo` sans mot de passe (`/etc/sudoers`, `sudoers.d`), comptes autres que root avec l'UID 0, programmes setuid inattendus (dont ceux placés dans `/tmp` ou `/home`), fichiers système modifiables par tous, `/etc/ld.so.preload` (rootkits), tâches cron qui téléchargent ou ouvrent un shell à distance, démarrage de session (`autostart`, `.bashrc`…), droits du dossier personnel.
- **Windows et Linux, comptes et secrets** (`secrets.rs`) : clés SSH privées **sans phrase secrète** (lue dans l'en-tête de la clé, sans l'afficher) ou lisibles par d'autres, `authorized_keys`, fichiers d'identifiants (`.aws/credentials`, `.git-credentials`, `.netrc`, `.docker/config.json`, jetons npm / GitHub…), fichiers nommés « mots de passe », « clé privée »… laissés dans Bureau, Documents ou Téléchargements, secrets tapés en clair dans l'historique des commandes. **Aucun secret n'est recopié dans le rapport** : seuls le nom du fichier et le type de problème apparaissent.
- **Windows et Linux, réseau** (`network.rs`) : fichier `hosts` (sites d'antivirus ou de mises à jour détournés = gravité élevée ; autre redirection = moyenne ; simple blocage de publicités = conforme), serveurs DNS, programmes joignables depuis le réseau (`ss -tulpn` sous Linux), proxy système.
- **Tous les systèmes** (`ports.rs`) : ports TCP en écoute sur toutes les interfaces (liste de services risqués : Telnet, FTP, SMB,
  RDP, VNC, bases de données, Redis, Docker non chiffré…). Lu dans `/proc/net/tcp`, `netstat -ano` (indépendant de la langue) ou
  `netstat -an` (macOS). Sous macOS, seuls les ports sont contrôlés.
- **« Non vérifié »** : le système n'a pas répondu (souvent faute de droits administrateur). Ce n'est jamais présenté comme « Conforme ».

Limites : ce n'est ni un antivirus ni un scanner de vulnérabilités logicielles (pas de recherche de CVE dans les programmes installés) ;
il vérifie des réglages courants. Les contrôles se testent avec un faux système (`host.rs`) : mêmes tests sur n'importe quel OS.

Tests : 42 (chaque contrôle en version défaillante, saine et « non vérifiée », lecture des ports sur des sorties réelles Linux / Windows
en français / macOS, ordre et filtrage du rapport, correction fournie pour chaque problème, clés SSH protégées ou non, aucun secret recopié,
fichier `hosts`, `sudo`, setuid, persistance). Dans l'application réelle (`e2e_audit.py`, `e2e_filescan.py`) : un faux dossier personnel avec clé
sans phrase secrète, fichier de mots de passe, identifiants AWS lisibles, historique et `.bashrc` piégés, tous retrouvés. **Non vérifié ici** : les
deux scripts PowerShell sur un vrai Windows (sorties de `Get-MpComputerStatus`, `Get-ScheduledTask`, `netsh wlan`, etc. ; la logique qui les
lit est testée sur des sorties écrites à la main, pas leur exécution), les Wi-Fi sous Windows dont le texte dépend de la langue (le repérage de « WEP »
et « ouvert » est approximatif), et tout contrôle sous macOS.

## Vérificateur de fichiers

`crates/utilities/src/modules/file_scanner/`. On indique le chemin d'un fichier **qu'on vient de télécharger ou de récupérer sur une clé**, et
l'outil l'examine **avant** qu'on l'ouvre ou le lance. Tout se passe sur la machine, **sans connexion** et **sans jamais exécuter ni ouvrir
le fichier**. Résultat : un verdict, une note de risque, le vrai type du fichier, les empreintes SHA-256 / SHA-1 / MD5 et un tableau de
constats (gravité, contrôle, constat, que faire).

**Ce que ce n'est pas : un antivirus.** Il n'a aucune base de signatures et n'appelle ni Defender, ni ClamAV, ni VirusTotal. Il repère des
*caractéristiques* (structure, motifs de code, techniques de camouflage). Il ne dit donc **jamais « sûr »** : le meilleur verdict est « Aucun
signe inquiétant détecté dans le contenu », accompagné du rappel qu'un fichier peut être dangereux sans qu'on le voie ici. L'empreinte SHA-256
affichée permet de la chercher soi-même sur virustotal.com (on n'y envoie que l'empreinte, pas le fichier).

Verdicts : *Très suspect* (au moins un constat critique), *Suspect* (note ≥ 20), *À vérifier* (note ≥ 6), *Aucun signe inquiétant*. Poids : critique 60,
élevée 25, moyenne 10, faible 3.

- **Vrai type** (`kinds.rs`) : reconnu d'après les premiers octets, jamais d'après l'extension (programme Windows PE, Linux ELF, Mach-O, ZIP / Office moderne, document
  Office ancien, PDF, RTF, raccourci `.lnk`, RAR, 7z, gzip, ISO, SQLite, images, scripts, pages web, texte, UTF-16 compris). Nom : double extension
  (`facture.pdf.exe`), caractère d'inversion de lecture (RTLO), nom rempli d'espaces, programme déguisé en document ou en image, contenu qui ne correspond pas à l'extension.
- **Programmes** (`binary.rs`, bibliothèque `goblin`) : structure PE (sections, packers UPX / ASPack / Themida / VMProtect, entropie, section écriture + exécution,
  point d'entrée hors du code, données ajoutées, date falsifiée, imports) et groupes de fonctions suspectes (injection dans un autre processus, enregistreur de frappe,
  anti-débogage, persistance, chiffrement + parcours de fichiers, privilèges) ; ELF (UPX, segments inscriptibles et exécutables).
- **Scripts et texte** (`content.rs`) : PowerShell (commande encodée, `IEX`, téléchargement, exécution cachée, contournement, **exclusions Defender**), lots (certutil, bitsadmin,
  suppression des clichés instantanés = signature des rançongiciels), VBScript / JScript, shells distants Linux, `curl | sh`, web shells PHP / ASP / JSP, obfuscation (blocs
  Base64, chaînes construites caractère par caractère), « télécharge puis exécute ».
- **Injection SQL** : `' OR '1'='1`, `UNION SELECT`, `; DROP TABLE`, `xp_cmdshell`, `INTO OUTFILE`, `LOAD_FILE`, `SLEEP` / `WAITFOR`, exploration de `information_schema`, et plusieurs
  techniques réunies. L'outil précise qu'**un fichier n'exécute pas du SQL tout seul** : le risque apparaît quand son contenu est collé dans une application ou importé dans une base.
  Les scripts `.sql` sont relus pour les instructions sensibles (`DROP DATABASE`, `GRANT ALL`, `CREATE USER`, chargement d'extensions) ; un script d'insertion ordinaire ne déclenche rien.
- **Autres injections** : formules de tableur dans un CSV (`=cmd|…`, `=HYPERLINK`), scripts et iframes invisibles dans une page web / SVG, entités externes XML (XXE), HTA.
- **Documents** : macros VBA (présence, exécution à l'ouverture, appels système) dans les anciens et nouveaux documents Office ; Éditeur d'équations ; liens DDE, modèles distants
  (injection de modèle), objets intégrés ; PDF (`/Launch`, JavaScript à l'ouverture, fichiers joints, noms masqués `/J#61vaScript`) ; RTF (`\objdata`) ; raccourcis qui lancent
  `powershell` / `mshta` / etc.
- **Archives** (`archive.rs`) : ZIP lu sans extraction (programmes et faux documents dedans, chemins `../` piégés « Zip-Slip », archive-bombe, éléments chiffrés non analysables, archives imbriquées).
  RAR, 7z, gzip et ISO sont signalés comme **non analysés** : il faut les extraire dans un dossier séparé et analyser chaque fichier.
- **Image qui cache un programme** : un programme ou un script collé après la fin réelle d'une image PNG / JPEG / GIF.
- **Origine et signature (Windows seulement)** : marque « téléchargé depuis Internet » (`Zone.Identifier` : zone, adresse de téléchargement, page d'origine) et signature numérique
  Authenticode (valide, absente, **modifiée après signature** = critique), vérifiées par PowerShell avec le chemin transmis par variable d'environnement.
- **EICAR** : la chaîne de test antivirus est reconnue (critique, avec la précision qu'elle est inoffensive).

**Dossier entier** (`folder.rs`) : le champ « …ou un dossier entier » (à la place du fichier) analyse tous les fichiers du dossier (avec ou sans sous-dossiers, 500 fichiers par défaut, 5000 au plus ; liens et jonctions jamais suivis). Chaque fichier reçoit la même analyse qu'en mode fichier (16 premiers Mo lus ; empreintes de tout le fichier jusqu'à 512 Mo). Le résultat compte les fichiers par verdict et dresse un tableau classé du plus grave au moins grave (verdict, note, chemin relatif, type, taille, constat principal, SHA-256). La signature numérique et la marque « téléchargé depuis Internet » ne sont lues qu'en mode fichier.

**Règles personnalisées** (`rules.rs`, champ facultatif, valable en mode fichier comme en mode dossier) : un sous-ensemble de YARA écrit à la main. Exemple :

```
rule Outil_interne {
  meta:
    severity = "medium"            // critical, high (défaut), medium, low, info (ou critique, élevée, moyenne, faible)
    description = "Outil d'administration à ne pas laisser traîner"
  strings:
    $a = "PsExec" nocase           // modificateurs : nocase, wide, ascii
    $b = { 4D 5A ?? 00 }           // octets, « ?? » = joker
    $c = /https?:\/\/[a-z0-9.]+\.onion/i   // expression régulière sur les octets (options i, s)
  condition:
    $a and ($b or $c) and filesize < 5MB
}
```
Conditions : `and` / `or` / `not`, parenthèses, `$a`, `#a > 2` (nombre d'occurrences), `any|all|2 of them`, `any of ($a*)`, `filesize` (suffixes KB, MB), `uint8/16/32(position)` et `uint16be/32be` (par exemple `uint16(0) == 0x5A4D` pour un en-tête « MZ »). Les mots-clés français (`règle`, `chaînes`, `gravité`, `conseil`, `et`, `ou`, `non`) sont aussi acceptés. Une erreur de syntaxe indique la ligne. Non gérés (et refusés clairement) : sauts et alternatives dans les octets, `fullword`, `import`, règles privées ou globales. 50 règles et 64 Ko au plus. Chaque règle déclenchée devient un constat (gravité de la règle, description, chaînes trouvées et leur nombre).

**Empreintes connues** (champ facultatif) : SHA-256, SHA-1 ou MD5, une par ligne, nom facultatif ensuite (le format de `sha256sum` est accepté, `#` commence un commentaire, 10 000 au plus). Un fichier dont l'empreinte figure dans la liste est signalé **critique**. Rien n'est envoyé en ligne : c'est la liste fournie par la personne (bulletin de sécurité, export d'un outil).

**Réputation de l'empreinte** (v0.75.0, `file_scanner/reputation.rs`, idée A14) : la case « Un seul fichier : demander à CIRCL hashlookup si son empreinte est connue » (décochée par défaut) interroge le service public **CIRCL hashlookup** (`GET https://hashlookup.circl.lu/lookup/sha256/<empreinte>`, sans clé ni compte). **Seule l'empreinte SHA-256 est envoyée, jamais le fichier ni son nom** ; la case est refusée en mode dossier (on n'envoie pas toutes les empreintes d'un dossier à un service public). La base recense surtout des fichiers **connus et courants** (listes de référence comme la NSRL du NIST) : un fichier connu donne un constat d'information (nom et taille connus, source, indice de confiance du service) qui **ne change pas le verdict** et rappelle que ce n'est pas une garantie ; un fichier **inconnu** n'est « ni bon ni mauvais signe » (fichier récent, rare ou à vous) ; un fichier que le service signale comme **malveillant** (champ `KnownMalicious`) devient un constat **critique** (verdict « très suspect »). Service injoignable, limite de débit (429) ou réponse illisible : constat « Réputation indisponible », l'analyse locale n'en dépend pas. Une ligne « Réputation (CIRCL hashlookup) » s'ajoute au résumé. Adresse remplaçable par `MULTITOOL_HASHLOOKUP_URL` pour les essais. **Vérifié** : 4 tests (lecture des réponses connu / inconnu / malveillant / erreurs, constats, requête réellement envoyée à un faux service local avec l'empreinte seule, empreinte invalide refusée avant tout envoi, refus avec un dossier, verdict inchangé) ; **non essayé sur le vrai service** : le format de réponse vient de sa documentation publique (le champ `KnownMalicious` est lu s'il existe ; un format différent donne « connu » sans détail ou « indisponible », jamais un faux « malveillant »).

Limites : analyse statique et heuristique ; les contenus chiffrés, compressés ou protégés par mot de passe ne sont pas lisibles ; un logiciel malveillant bien fait peut ne
rien déclencher ; des faux positifs sont possibles (un texte qui *explique* une injection SQL est signalé, mais seulement à un niveau modéré). Les 64 premiers Mo seuls sont analysés
(les empreintes couvrent tout le fichier). **Non vérifié ici** : la vérification de signature et la lecture de `Zone.Identifier` sous un vrai Windows (leurs lecteurs de texte sont testés
sur des sorties écrites à la main) ; l'analyse PE n'est testée que sur des exécutables fabriqués par les tests, pas sur de vrais programmes Windows.

Tests : 48 (types réels, nom, chaque famille de motifs dans sa version piégée et sa version inoffensive, PE fabriqué octet par octet, ZIP fabriqués, verdicts, sans écrire la chaîne
EICAR sur le disque pour ne pas déclencher l'antivirus des machines de test). Dans l'application réelle (`e2e_filescan.py`) : douze fichiers d'essai (dont EICAR, faux PDF
`.pdf.exe`, dropper PowerShell, requêtes SQL, web shell, PDF JavaScript, ZIP piégé, document avec macro) analysés, aucun fichier modifié, message clair pour un chemin absent.

## Fiche de la machine et gestionnaire de démarrage

- **Fiche de la machine** (`machine_info/`, bibliothèque `sysinfo`) : nom, système et version, noyau, architecture, durée depuis
  le démarrage, processeur (modèle, cœurs physiques et logiques, fréquence), mémoire et mémoire d'échange, tableau des disques (type,
  système de fichiers, total, libre, occupé) et températures quand le système les expose (rarement sous Windows). Exportable en PDF.
  Ajouts : modèle, carte mère et BIOS/UEFI (Linux : `/sys/class/dmi/id` ; Windows : PowerShell `Win32_BIOS`), carte graphique (Windows), **batterie** (charge, santé = capacité actuelle / d'origine, cycles) et un bloc « À surveiller » (RAM ≥ 90 %, disque < 10 % libre, plus de 30 jours sans redémarrage, batterie sous 60 %).
  Deux cases : **« Lire la santé des disques (S.M.A.R.T.) »** (cochée par défaut ; ajoute une ligne « Santé du disque » par disque physique : *Bon état*, *À surveiller* ou *Défaillant*, avec température, heures de fonctionnement, usure) et **« Chercher les mises à jour en attente »** (décochée : ligne « Mises à jour en attente » avec le nombre, dont les mises à jour de sécurité, et la liste dans le texte ; rien n'est installé). Santé des disques : Linux `smartctl -j` (paquet `smartmontools`, souvent les droits administrateur ; secteurs réalloués, en attente ou irrécupérables, usure, réserve et erreurs NVMe, alerte critique, 60 °C et plus), Windows `Get-PhysicalDisk` et compteurs de fiabilité (PowerShell), macOS `diskutil` (état S.M.A.R.T.) ; quand la lecture est impossible, la ligne dit pourquoi. Mises à jour : `apt list --upgradable` ou `dnf check-update` (Linux, d'après la dernière actualisation des paquets), service Windows Update via PowerShell et `softwareupdate -l` (macOS), qui contactent le serveur et peuvent durer jusqu'à une minute. Les disques en mauvais état et les mises à jour de sécurité alimentent le bloc « À surveiller ». Le rapport complet de diagnostic n'active aucune des deux cases.
- **Gestionnaire de démarrage** (`startup_manager/`) : tableau à cocher des programmes lancés à l'ouverture de session, boutons
  « Désactiver au démarrage », « Réactiver au démarrage », « Actualiser ». **Rien n'est supprimé**, on change un interrupteur ;
  les changements valent à la prochaine ouverture de session. Non proposé sous macOS.
  - *Linux* : fichiers `.desktop` de `~/.config/autostart` et de `$XDG_CONFIG_DIRS/autostart` (`/etc/xdg`). Désactiver écrit
    `Hidden=true` (et `X-GNOME-Autostart-enabled=false` s'il existe) ; pour une entrée du système, une copie est créée chez
    l'utilisateur, le fichier du système n'est jamais modifié. Les noms de fichier avec `/` ou `..` sont refusés.
  - *Windows* : clés `Run` (HKCU, HKLM, HKLM 32 bits) et dossiers Démarrage (utilisateur et tous). L'état est écrit dans
    `...\Explorer\StartupApproved\<Run|Run32|StartupFolder>` (valeur binaire de 12 octets, premier octet 2 = actif, 3 = désactivé
    + date), comme le Gestionnaire des tâches ; la commande elle-même n'est pas touchée. Les entrées de HKLM demandent les droits
    administrateur : l'erreur est affichée sans bloquer les autres lignes.
  Colonne **Conseil** : « Souvent inutile au démarrage » (Spotify, Teams, OneDrive, mises à jour…), « À conserver » (sécurité, pilotes) ou « Fichier introuvable » (entrée orpheline), d'après le nom et la commande.
  **Impact au démarrage** (idée A15, `boot.rs`) :
  - *Windows* : colonne « Impact au démarrage » tirée du journal que Windows tient lui-même (`Microsoft-Windows-Diagnostics-Performance/Operational`, lu par PowerShell `Get-WinEvent`) : événement 100 (durée du dernier démarrage, ligne « Dernier démarrage mesuré ») et événements 101 (programmes qui ont ralenti le démarrage : `Name`, `FriendlyName`, `DegradationTime`). Chaque entrée est rapprochée d'un relevé par le nom de son fichier, sinon par son nom affiché (4 caractères au moins de part et d'autre) ; le relevé le plus récent de chaque programme est retenu. Texte : « Ralentit le démarrage de 6,1 s », « Aucun ralentissement signalé » (Windows ne l'a pas jugé fautif : pas qu'il ne coûte rien) ou « Désactivé ». Une ligne « Programmes de démarrage signalés comme lents » compte les entrées actives concernées. Si le journal est illisible ou vide (droits administrateur parfois nécessaires), la colonne n'apparaît pas et le texte dit pourquoi.
  - *Linux* : pas de colonne (systemd ne mesure pas les programmes de la session), seulement la ligne « Dernier démarrage du système » d'après `systemd-analyze time` (« 15,6 s (dont 8,4 s une fois le noyau démarré) »), absente si la commande n'existe pas.

Tests : 2 tests de la fiche (dont un sur la vraie machine), 10 du gestionnaire (fichiers `.desktop`, entrée système surchargée sans être
modifiée, indicateur GNOME, insertion avant une autre section, noms dangereux, échecs partiels), 7 de l'impact au démarrage (événements 100/101 factices :
dernier démarrage, relevé le plus récent par programme, objet seul au lieu d'un tableau, JSON illisible, rapprochement par fichier puis par nom, durées de
`systemd-analyze` ; colonne présente seulement quand une mesure existe). Dans l'application réelle
(`e2e_startup.py`, vrai dossier `autostart`) : désactivation, réactivation, fichier système intact. **Non vérifié ici** : tout le côté
Windows (registre `StartupApproved`), qui n'est compilé que par la CI.

## Désinstalleur de programmes

Équivalent de Revo Uninstaller, dans `crates/utilities/src/modules/program_uninstaller/`. **Windows uniquement** : il n'apparaît
pas dans la liste sous Linux et macOS (pas de registre).

**Utilisation**

1. Choisissez « Choisir un programme installé » (le champ « Nom du programme » filtre la liste), cliquez sur Exécuter : la liste
   des programmes s'affiche avec des cases à cocher (nom, éditeur, version, taille).
2. Cochez **un** programme puis « Désinstaller puis chercher les restes » : après confirmation, le désinstalleur du programme
   s'ouvre dans sa propre fenêtre (avec l'éventuelle demande d'autorisation de Windows) et Multitool attend sa fin.
   « Chercher les restes seulement » saute la désinstallation (programme déjà retiré à la main, entrée cassée).
3. Les restes trouvés s'affichent : type (dossier, fichier, clé de registre), emplacement, taille, correspondance.
   « Élevée » (nom identique, dossier d'installation, entrée de désinstallation) est **cochée d'office** ; « À vérifier »
   (nom voisin, ex. `FooEditorPro` pour `Foo Editor`) est **décochée** : regardez avant de cocher.
4. « Supprimer définitivement la sélection » : confirmation chiffrée (le choix par défaut est « Annuler »), puis suppression
   **sans passer par la corbeille**. Un bilan indique ce qui est supprimé ou refusé et l'espace libéré.
5. **Point de restauration** (case « Créer un point de restauration Windows avant de désinstaller ») : avant de lancer le désinstalleur,
   Multitool demande à Windows un point de restauration (`Checkpoint-Computer`, type « désinstallation d'application »). Il demande les droits
   administrateur et la protection du système activée sur le disque ; Windows ne crée par défaut qu'un point par 24 h et le dit dans sa
   réponse, affichée telle quelle dans le compte rendu (ligne « Point de restauration »). **Si le point ne peut pas être créé, rien n'est désinstallé**
   et le message explique comment continuer (décocher la case). La description du point (« Multitool : avant désinstallation de … ») passe par une
   variable d'environnement et le nom du programme est filtré (lettres, chiffres et quelques signes, 80 caractères) : aucune injection de commande.
6. **Programmes rarement utilisés** (mode « Repérer les programmes rarement utilisés », seuil de 3 mois à 2 ans, 6 mois par défaut) : classe les
   programmes du moins récemment lancé au plus récent (colonnes : dernier lancement, nombre de lancements, date d'installation, verdict *Rarement
   utilisé* / *Aucun lancement relevé* / *Inconnu* / *Utilisé récemment*) et additionne l'espace des rarement utilisés (taille estimée par le programme).
   Rien n'est coché ; les boutons de désinstallation sont les mêmes. **Source** : le relevé UserAssist de l'Explorateur
   (`HKCU\…\Explorer\UserAssist`, noms codés en ROT13, dernier lancement et compteur lus aux octets 60 et 4), rapproché de chaque programme par son
   dossier (`InstallLocation`, sinon dossier de `DisplayIcon` ou du désinstalleur ; un dossier trop général comme `Program Files` n'est jamais
   retenu) ou par le nom d'un raccourci. **Limites** : un programme lancé par un autre programme, une tâche planifiée ou la ligne de commande n'y
   figure pas, d'où le verdict prudent « Aucun lancement relevé » (et « Inconnu » pour un programme installé depuis moins que le seuil, ou quand
   aucun lancement n'a pu être relevé sur la machine).
7. Pour un programme **déjà désinstallé** depuis longtemps : choisissez « Chercher les restes d'un programme déjà désinstallé »
   et saisissez son nom (3 lettres au moins). « Chercher de nouveau » relance la recherche (utile si le désinstalleur du programme
   s'est relancé à part et n'avait pas fini).

**Où il cherche** : dossiers directs de Program Files (32 et 64 bits), ProgramData, AppData (Roaming, Local, LocalLow, Local\Programs,
Temp), menu Démarrer (utilisateur et commun) et Bureau ; dans le registre `HKCU\SOFTWARE`, `HKLM\SOFTWARE` et `WOW6432Node`
(clé du programme, ou `Éditeur\Programme`), et l'entrée de la liste des programmes si elle subsiste. Ne sont **pas** cherchés :
services, tâches planifiées, pilotes, associations de fichiers, Documents.

**Garde-fous** (le logiciel touche à des fichiers : tout est fait pour qu'il ne puisse pas supprimer autre chose)

- On ne supprime **que ce que la recherche vient de trouver** : à la suppression, la recherche est refaite et chaque élément demandé
  doit encore y figurer, sinon il est ignoré (« n'est plus présent ou ne correspond plus »).
- Jamais un dossier racine (AppData, Program Files…), jamais hors des dossiers fouillés, jamais de chemin avec `..`.
  Un dossier d'installation personnalisé (`D:\Jeux\Foo`) n'est accepté que s'il est enregistré par le programme lui-même.
- Registre : jamais une racine, `Microsoft`, `Classes`, `Policies`, ni une clé hors de `SOFTWARE`. Chaque clé est **exportée en
  `.reg`** avant suppression (dans `%LOCALAPPDATA%\Multitool\Sauvegardes du registre\`) ; si la sauvegarde échoue, la clé est conservée.
  Pour restaurer : double-clic sur le fichier `.reg`.
- Noms trop courts (moins de 3 lettres) ou génériques (`Microsoft`, `Java`, `Intel`, dossier de l'éditeur…) : jamais proposés par
  ressemblance.
- Un lien symbolique ou une jonction est supprimé lui-même, sans suivre sa cible.
- Supprimer des clés `HKLM` ou des dossiers protégés demande de lancer Multitool en administrateur ; sinon l'élément est signalé
  « accès refusé » et conservé.

**Tests** : la logique passe par deux interfaces (`RegistryApi` et `System`) ; les tests utilisent un faux système en dossier
temporaire (flux complet liste → désinstallation → restes → suppression, voisins intacts, requêtes hors recherche refusées,
clés protégées ; point de restauration créé avant la désinstallation ou refusé sans rien désinstaller ; 7 tests de `usage.rs` sur des données UserAssist
factices : ROT13, identifiants de dossiers connus, `FILETIME`, dossier du programme, dernier lancement, verdicts ; classement et verdicts du mode « rarement utilisés »). La compilation avec `--features uninstaller-fixture` (jamais activée dans les installateurs) permet de lancer
l'application réelle sous Linux sur ce faux système, pour tester l'interface de bout en bout. Le code qui lit le vrai registre
(`system/windows.rs`, crate `winreg` : registre, UserAssist, `Checkpoint-Computer`) ne peut être vérifié que par la compilation GitHub : il n'a pas été essayé sur un vrai Windows. En essai de bout en bout, `launches.json` (lancements factices), `restore_points.txt` et `restore_points_refused` du dossier d'essai remplacent UserAssist et Windows.

## Traducteur

Dossier `crates/utilities/src/modules/translator/`. Traduit un texte entre **65 langues**, des plus parlées au monde
(anglais, chinois mandarin, hindi, espagnol, français, arabe, bengali, portugais, russe, ourdou, indonésien, allemand, japonais…)
à des langues moins répandues (liste dans `languages.rs`, classée par nombre de locuteurs).

Lorsque la langue d'origine est « détection automatique », une **estimation locale** de la langue (écriture dominante puis mots courants : fr, en, es, de, it, pt, nl, russe, arabe, hindi, thaï, japonais, coréen, chinois, grec) s'affiche avec un indice de confiance, et signale un texte déjà dans la langue demandée.

- Champs : **un seul** de « texte », « fichier » ou « dossier » (en remplir deux donne une erreur claire), dossier d'enregistrement
  des traductions (facultatif), langue d'origine (« Détecter la langue » par défaut), langue de destination (français par défaut),
  adresse e-mail facultative, mémoire de traduction (utiliser et enrichir par défaut, ne pas l'utiliser, ou la vider puis l'utiliser)
  et case « écraser les traductions déjà enregistrées ».
- **Service utilisé** : [MyMemory](https://mymemory.translated.net), gratuit, sans compte ni clé. **Internet est nécessaire** et le texte
  saisi est envoyé à ce service. D'après sa documentation, la limite gratuite est de l'ordre de quelques milliers de caractères par jour
  sans adresse e-mail, et nettement plus haute en en indiquant une (champ facultatif) ; quand elle est atteinte, un message l'explique.
  La qualité est correcte pour des phrases courantes, moins bonne que les grands services payants.
- Les textes saisis vont jusqu'à 10 000 caractères. Ils sont découpés en morceaux de 450 octets (limite du service), coupés entre les phrases ;
  la mise en page (sauts de ligne, espaces) est conservée et la barre de progression indique « partie N sur M ».

### Mémoire de traduction

Chaque ligne traduite est gardée **sur cet ordinateur** (fichier `translation_memory.json` dans `%LOCALAPPDATA%\Multitool` sous Windows,
`~/Library/Application Support/Multitool` sous macOS, `~/.local/share/multitool` sous Linux), avec la paire de langues. Quand une ligne
revient (une phrase répétée dans un texte, un sous-titre identique, une nouvelle version d'un document), elle vient de la mémoire : **rien
n'est renvoyé au service**, ce qui ménage la limite quotidienne. Le récapitulatif indique combien de phrases ont été reprises, combien
ont été envoyées et la taille de la mémoire.

- Une phrase est retrouvée seulement si le texte, la langue d'origine choisie (y compris « détection automatique ») et la langue de destination sont les mêmes.
- La mémoire garde au plus 20 000 phrases (les plus anciennes sont oubliées d'abord). Les phrases de plus de 450 octets sont découpées et chaque morceau est gardé.
- **Elle sert de reprise** : quand la limite quotidienne du service est atteinte au milieu d'un texte ou d'un lot, tout ce qui était
  déjà traduit est gardé ; relancez la même traduction plus tard (ou avec une adresse e-mail), seul le reste est envoyé.
- **Confidentialité** : la mémoire contient **en clair** les phrases que vous avez traduites, et elles ne quittent pas l'ordinateur autrement que pour être traduites.
  Choisissez « La vider, puis l'utiliser » pour l'effacer, ou « Ne pas l'utiliser » pour ne rien garder. Un fichier de mémoire abîmé est mis de côté (`.corrupt`), jamais écrasé.

### Fichiers et dossiers

Formats : `.txt`, `.md` (Markdown), `.srt` et `.vtt` (sous-titres). Les originaux ne sont **jamais modifiés** : la traduction est écrite à
côté, sous le nom `nom.<langue>.<extension>` (`film.srt` → `film.fr.srt`), ou dans le dossier d'enregistrement choisi (créé au besoin).

- **Structure conservée** : textes bruts (indentation, fins de ligne Windows ou Unix, lignes sans lettres comme `---` ou `12.50`) ;
  Markdown (marqueurs de titres, puces, numéros, citations, cases à cocher ; **les blocs de code** ``` et ~~~ ne sont pas envoyés) ;
  sous-titres (numéros, horaires, `WEBVTT`, `NOTE`, `STYLE`, `REGION`, identifiants de repères et balises `<i>`, `{\an8}`).
  Seules les lignes de texte vont au service, **une ligne à la fois** (les lignes de plus de 450 octets sont coupées entre les phrases).
- **Dossier** : seul le premier niveau est parcouru ; 50 fichiers au plus par traduction (relancez pour les suivants). Les fichiers déjà
  nommés comme une traduction vers la langue demandée (`film.fr.srt` quand on traduit vers le français) sont laissés de côté et comptés.
  Un fichier dont la traduction existe déjà est ignoré, sauf si la case « écraser » est cochée.
- **Codage** : UTF-8 (avec ou sans BOM) ; un ancien fichier Windows-1252 est reconnu, converti et enregistré en UTF-8 (le tableau le signale). UTF-16 et fichiers binaires sont refusés avec un message.
  Fichiers de 2 Mo et 200 000 caractères au plus.
- **Limite atteinte en cours de lot** : le fichier en cours n'est pas écrit à moitié, les suivants sont marqués « non traité » et le rapport
  explique comment reprendre. Les fichiers déjà terminés sont conservés.
- Le rapport donne le nombre de fichiers traduits, ignorés ou en erreur, les lignes reprises de la mémoire et envoyées au service, et un tableau
  fichier par fichier (format, lignes, mémoire, service, état, destination), exportable en CSV, JSON ou PDF.

- Pour les essais, la variable d'environnement `MULTITOOL_TRANSLATE_URL` remplace l'adresse du service.
- **Tests** : faux serveur MyMemory local (phrases répétées, nouvelle exécution avec une mémoire relue sur disque, autre paire de langues, vidage, reprise après limite atteinte, lots de `.txt`/`.md`/`.srt`, dossier d'enregistrement, écrasement, ancien codage, contrôles avant tout envoi) et essai dans la vraie fenêtre.
- **Non vérifié** : un appel réel au service MyMemory (le poste de développement n'a pas accès à internet en dehors de quelques sites) ;
  le format des réponses est celui de sa documentation et testé contre un faux serveur local.
