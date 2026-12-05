# Multitool

<p align="center"><img src="ui/img/logo.svg" alt="Logo de Multitool" width="110"></p>

**Multitool** regroupe dans une seule application de bureau plusieurs utilitaires du quotidien : réseau, fichiers, système, sécurité, traduction et téléchargement de vidéo. Elle est conçue pour **Windows, Linux et macOS** ; Windows est la cible principale, mais les essais réels ont surtout été faits sous Linux (voir les limites indiquées dans chaque section).

- Interface graphique simple, avec thème clair, sombre et un **mode contraste élevé** intégré.
- Chaque résultat peut être copié ou **exporté en PDF** ; chaque outil garde en mémoire ses dernières exécutions tant que le logiciel est ouvert.
- Écrit en Rust avec [Tauri 2](https://tauri.app) : léger, sans service en arrière-plan. Les outils s'ajoutent en déposant un seul fichier (voir [Pour les développeurs](#pour-les-développeurs)).

## Sommaire

- [Les outils en un coup d'œil](#les-outils-en-un-coup-dœil)
- [Installation](#installation)
  - [Installer sur Windows](#installer-sur-windows)
  - [Installer sur Linux](#installer-sur-linux)
  - [Installer sur macOS](#installer-sur-macos)
- [Utilisation](#utilisation)
  - [Interface et modes d'affichage](#interface-et-modes-daffichage)
  - [Exporter un résultat en PDF](#exporter-un-résultat-en-pdf)
- [Détail des outils](#détail-des-outils)
  - [Téléchargeur de vidéo](#téléchargeur-de-vidéo)
  - [Scanner de réseau et scanner de ports](#scanner-de-réseau-et-scanner-de-ports)
  - [Outils de diagnostic réseau](#outils-de-diagnostic-réseau)
  - [Outils disque](#outils-disque)
  - [Audit de sécurité](#audit-de-sécurité)
  - [Fiche de la machine et gestionnaire de démarrage](#fiche-de-la-machine-et-gestionnaire-de-démarrage)
  - [Désinstalleur de programmes](#désinstalleur-de-programmes)
  - [Traducteur](#traducteur)
- [Pour les développeurs](#pour-les-développeurs)
  - [Principe](#principe)
  - [Structure du projet](#structure-du-projet)
  - [Liste des identifiants des utilitaires](#liste-des-identifiants-des-utilitaires)
  - [Ajouter un utilitaire](#ajouter-un-utilitaire)
  - [Compiler et lancer](#compiler-et-lancer)
  - [Compilation Windows / Linux / macOS](#compilation-windows--linux--macos)
  - [Logo](#logo)
  - [Tests](#tests)
- [Journal des modifications](#journal-des-modifications)

## Les outils en un coup d'œil

Cliquez sur le nom d'un outil pour lire sa description détaillée. « Tous » = Windows, Linux et macOS.

**Réseau**

| Outil | Ce qu'il fait | Systèmes |
|---|---|---|
| [Scanner de réseau](#scanner-de-réseau-et-scanner-de-ports) | Liste les machines allumées d'un réseau (`192.168.1.0/24`), avec nom et adresse MAC | Tous |
| [Scanner de ports](#scanner-de-réseau-et-scanner-de-ports) | Teste les ports TCP d'une machine (de quelques ports aux 65 535) et liste les ports ouverts | Tous |
| [Informations sur ma connexion](#outils-de-diagnostic-réseau) | Cartes réseau, passerelle, serveurs DNS, adresse publique | Tous |
| [Test DNS](#outils-de-diagnostic-réseau) | Compare réponse et vitesse de plusieurs serveurs DNS (détecte un blocage Pi-hole) | Tous |
| [Test de latence et de débit](#outils-de-diagnostic-réseau) | Latence TCP (min, moyenne, max, instabilité, pertes) et débit descendant | Tous |
| [Traceroute](#outils-de-diagnostic-réseau) | Chemin jusqu'à un site, saut par saut | Tous |
| [Wake-on-LAN](#outils-de-diagnostic-réseau) | Allume un PC du réseau avec son adresse MAC | Tous |

**Fichiers**

| Outil | Ce qu'il fait | Systèmes |
|---|---|---|
| [Vérificateur d'intégrité de fichier](#outils-disque) | SHA-256, SHA-1, MD5 d'un fichier, comparés à l'empreinte publiée | Tous |
| [Analyseur d'espace disque](#outils-disque) | Ce qui occupe la place dans un dossier, du plus gros au plus petit | Tous |
| [Nettoyeur de fichiers temporaires](#outils-disque) | Liste et supprime caches et fichiers temporaires anciens | Tous |
| [Détecteur de doublons](#outils-disque) | Trouve les fichiers identiques et supprime les copies en trop | Tous |

**Système**

| Outil | Ce qu'il fait | Systèmes |
|---|---|---|
| [Fiche de la machine](#fiche-de-la-machine-et-gestionnaire-de-démarrage) | Système, processeur, mémoire, disques et place libre, températures | Tous |
| [Gestionnaire de démarrage](#fiche-de-la-machine-et-gestionnaire-de-démarrage) | Désactive / réactive les programmes lancés à l'ouverture de session | Windows, Linux |
| [Désinstalleur de programmes](#désinstalleur-de-programmes) | Désinstalle un programme puis cherche et supprime ses restes | Windows |

**Sécurité**

| Outil | Ce qu'il fait | Systèmes |
|---|---|---|
| [Audit de sécurité](#audit-de-sécurité) | Contrôle pare-feu, antivirus, chiffrement, accès à distance, ports ouverts… et explique comment corriger (lecture seule) | Windows, Linux (ports seulement sous macOS) |

**Internet**

| Outil | Ce qu'il fait | Systèmes |
|---|---|---|
| [Téléchargeur de vidéo](#téléchargeur-de-vidéo) | Télécharge une vidéo depuis un lien, avec barre d'avancement | Tous (yt-dlp pour les pages de sites vidéo) |

**Texte**

| Outil | Ce qu'il fait | Systèmes |
|---|---|---|
| [Traducteur](#traducteur) | Traduit un texte entre plus de 60 langues, avec détection de la langue d'origine (internet requis) | Tous |

## Installation

Les installeurs sont produits automatiquement par GitHub à chaque modification du code. Pour les télécharger :

1. Ouvrir l'onglet **Actions** du dépôt, puis la dernière exécution « Compilation » terminée avec succès (coche verte).
2. En bas de la page, rubrique **Artifacts**, télécharger l'archive de votre système : `multitool-windows`, `multitool-linux` ou `multitool-macos`, puis la décompresser.
3. Pour une version étiquetée (ex. `v0.5.0`), les mêmes fichiers sont aussi dans l'onglet **Releases**, avec un lien direct.

Puis suivre la procédure de votre système :

- [Installer sur Windows](#installer-sur-windows)
- [Installer sur Linux](#installer-sur-linux)
- [Installer sur macOS](#installer-sur-macos)

### Installer sur Windows

Lancer `Multitool_<version>_x64-setup.exe` et suivre l'assistant, en français. Aucun droit administrateur n'est demandé : le programme s'installe pour l'utilisateur courant. Tant que l'installateur n'est pas signé, Windows SmartScreen peut afficher « Windows a protégé votre ordinateur » : cliquer sur **Informations complémentaires**, puis **Exécuter quand même**. Pour désinstaller : Paramètres > Applications > Multitool.

**Détails de l'installateur et obtention du `.exe`**

Le fichier à distribuer est un installateur unique : **`Multitool_<version>_x64-setup.exe`** (le numéro suit la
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

### Installer sur Linux

Les fichiers se récupèrent dans l'artefact `multitool-linux` (onglet *Actions* de GitHub, dernière exécution réussie, ou
*Releases* pour une version étiquetée). Trois formats sont produits, **compilés sous Ubuntu 22.04** : ils demandent donc une
distribution au moins aussi récente (Ubuntu 22.04, Debian 12, Fedora 36 ou plus). L'application utilise WebKitGTK 4.1 pour
l'affichage.

| Format | Pour quelles distributions | Installation |
|---|---|---|
| `.deb` | Ubuntu, Debian, Linux Mint… | `sudo apt install ./Multitool_<version>_amd64.deb` (apt installe les dépendances tout seul) |
| `.rpm` | Fedora, openSUSE… | `sudo dnf install ./Multitool-<version>-1.x86_64.rpm` (ou `sudo zypper install` sous openSUSE) |
| `.AppImage` | n'importe laquelle, sans installation | `chmod +x Multitool_<version>_amd64.AppImage` puis `./Multitool_<version>_amd64.AppImage` |

- **Après un `.deb` ou `.rpm`** : « Multitool » apparaît dans le menu des applications (catégorie Utilitaires) ; en terminal, la
  commande est `multitool`. **Désinstaller** : `sudo apt remove multitool` ou `sudo dnf remove multitool`.
- **AppImage** : si elle refuse de se lancer avec une erreur sur FUSE (Ubuntu 22.04 et plus), installer `sudo apt install libfuse2`
  (Ubuntu 24.04 : `libfuse2t64`), ou la lancer avec `--appimage-extract-and-run`. Pour la retirer, il suffit de supprimer le fichier.
- **Dépendances à installer à la main** si le gestionnaire de paquets ne le fait pas (AppImage exceptée, qui embarque presque tout) :
  `libwebkit2gtk-4.1-0` et `libgtk-3-0` (Debian, Ubuntu) ou `webkit2gtk4.1` et `gtk3` (Fedora).
- **Données** : le logiciel n'écrit ses réglages (thème, dernier dossier choisi) que dans le dossier de données de l'utilisateur ;
  rien n'est installé hors du paquet.
- **Outils** : sans droits administrateur, tout fonctionne. Les outils qui lisent des fichiers réservés (audit de sécurité :
  `/etc/shadow`) affichent « Non vérifié » pour ce point ; le désinstalleur de programmes n'existe pas sous Linux ; le gestionnaire
  de démarrage agit sur `~/.config/autostart`. Pour le traceroute, installer `traceroute` ou `tracepath` (`sudo apt install traceroute`).
  Pour les pages de sites vidéo : `pip install yt-dlp` (voir [Téléchargeur de vidéo](#téléchargeur-de-vidéo)).
- **Compiler soi-même** : voir [Compiler et lancer](#compiler-et-lancer) ; paquets de développement nécessaires :
  `libwebkit2gtk-4.1-dev build-essential libxdo-dev libssl-dev libayatana-appindicator3-dev librsvg2-dev`.

**Non vérifié ici** : les trois paquets sont compilés par la CI, mais je n'ai pas pu les installer sur une vraie distribution
(seul l'exécutable a été lancé et testé sous Ubuntu 24.04). Les noms de fichiers ci-dessus sont ceux relevés dans le journal de la CI
(version 0.5.0) ; les dépendances suivent les conventions de Tauri. Si une commande échoue, regardez le nom réel du fichier
téléchargé. Le zip d'un artefact GitHub fait perdre le droit d'exécution de l'AppImage : le `chmod +x` est donc indispensable.

### Installer sur macOS

Le fichier est **`Multitool_<version>_universal.dmg`**, dans l'artefact `multitool-macos` (onglet *Actions*, ou *Releases*).
Il fonctionne sur les Mac à processeur Intel **et** sur les Mac Apple (M1 et suivants) : une seule version pour les deux.

1. Ouvrir le `.dmg` (double-clic), puis **glisser Multitool dans le dossier Applications**. Éjecter ensuite le disque virtuel.
2. **Premier lancement** : l'application n'est pas signée par Apple (la signature est payante), macOS la bloque donc au premier
   essai avec un message du type « Multitool ne peut pas être ouvert ». C'est attendu. Selon la version de macOS :
   - *macOS 14 (Sonoma) et plus ancien* : dans Applications, **clic droit sur Multitool, « Ouvrir »**, puis confirmer « Ouvrir ».
   - *macOS 15 (Sequoia) et plus récent* : le clic droit ne suffit plus. Essayer d'ouvrir l'application une fois, puis
     **Réglages Système > Confidentialité et sécurité**, descendre jusqu'au message sur Multitool et cliquer **« Ouvrir quand même »**
     (mot de passe ou Touch ID demandé).
   - *Dans les deux cas, en terminal* (alternative) : `xattr -dr com.apple.quarantine /Applications/Multitool.app`, puis lancer
     normalement.
   Cette étape n'est nécessaire qu'une seule fois.
3. **Désinstaller** : glisser Multitool d'Applications vers la Corbeille.

- **Outils disponibles sous macOS** : tous les outils réseau, fichiers, le traducteur, le téléchargeur de vidéo, la fiche de la machine,
  et l'audit de sécurité **limité aux ports ouverts**. Le désinstalleur de programmes et le gestionnaire de démarrage ne sont pas
  proposés. Le nettoyeur de fichiers temporaires ne traite que les journaux et `~/Library/Caches`.
- **yt-dlp** (pages de sites vidéo) : `brew install yt-dlp` (voir [Téléchargeur de vidéo](#téléchargeur-de-vidéo)).
- **Compiler soi-même** : installer Xcode Command Line Tools (`xcode-select --install`), [Rust](https://rustup.rs) et
  [Node.js](https://nodejs.org) 20 ou plus, puis `npm install` et `npm run build -- --bundles dmg` ; le fichier est dans
  `target/release/bundle/dmg/`.

**Non vérifié ici** : aucun Mac n'était disponible. Le `.dmg` est compilé par la CI sur un Mac de GitHub, mais il n'a jamais été
ouvert ni lancé, et les étapes d'autorisation ci-dessus suivent le comportement documenté de macOS. Dites-moi ce qui diffère.

## Utilisation

Choisir un outil dans la liste de gauche, remplir son formulaire, puis cliquer sur « Exécuter » (ou `Ctrl+Entrée`). Le résultat s'affiche à droite.

### Interface et modes d'affichage

- **Liste à gauche**, regroupée par catégorie, avec recherche (`Ctrl+K`, `Échap` pour vider).
- **Formulaire à gauche du contenu, afficheur de résultat à droite**, avec un bouton « Copier le résultat ».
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
- **Champ dossier** : bouton « Parcourir… » (boîte de dialogue du système) ; le dernier dossier choisi est mémorisé
  pour chaque utilitaire.
- **Thème** : Automatique (suit le système), Clair ou Sombre.
- **Contraste élevé** : bouton en haut à droite, combinable avec le thème clair ou sombre.
  - Clair + contraste : noir sur blanc, bleu profond, traits de 2 px.
  - Sombre + contraste : blanc sur noir, jaune signal, anneau de focus cyan.
  - L'élément sélectionné est plein et l'interrupteur change de position : l'état ne dépend jamais de la seule couleur.
  - Au premier lancement, le contraste suit le réglage du système (`prefers-contrast`) ; le choix est ensuite mémorisé.
- Navigation complète au clavier, focus toujours visible, lien « Aller au contenu », annonces pour lecteurs d'écran.
- Compatible avec le mode « Contraste » de Windows (couleurs forcées).

### Exporter un résultat en PDF

Le bouton **Exporter en PDF**, à côté de « Copier le résultat », fonctionne pour tous les utilitaires. Il produit un rapport A4 :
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

## Détail des outils

Pour chaque outil : ce qu'il fait, ses limites et ce qui a été vérifié (ou non) pendant le développement.

### Téléchargeur de vidéo

Formulaire : **lien de la vidéo**, **dossier de destination** (bouton « Parcourir… », dossier Téléchargements proposé la
première fois, puis le dernier dossier utilisé) et **qualité maximale** (utilisée pour les sites vidéo seulement).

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
- Le fichier est écrit en `.part` puis renommé à la fin : une vidéo incomplète n'a jamais l'air d'une vidéo valide,
  et le `.part` est supprimé en cas d'échec.
- Un fichier existant n'est jamais écrasé : le nouveau devient `video (1).mp4`, `video (2).mp4`…
- Les noms de fichiers sont rendus valides sur Windows, macOS et Linux et ne peuvent pas sortir du dossier choisi.
- Le dossier de destination est créé s'il n'existe pas.
- Lien introuvable (erreur 404 ou 410) : message « Lien introuvable » sans passer par yt-dlp. Autres erreurs du
  serveur (403, 429…) : yt-dlp prend le relais s'il est installé.
- Limite connue : il n'y a pas encore de bouton d'annulation.

Ne téléchargez que des vidéos que vous avez le droit de copier, dans le respect des conditions des sites concernés.

### Scanner de réseau et scanner de ports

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
  (première ligne annoncée par le service, ex. `SSH-2.0-OpenSSH…`).
- Durée : un scan complet des 65 535 ports est instantané sur sa propre machine, mais peut durer plusieurs minutes sur une machine
  qui ne répond pas (délai × ports ÷ 128 connexions simultanées) ; la barre d'avancement montre où l'on en est.
  Il n'y a pas encore de bouton pour annuler un traitement en cours.

**Autorisation** : scanner un réseau ou une machine qui ne vous appartient pas peut être illégal. Pour toute adresse hors réseau privé
(hors 10.x, 172.16-31.x, 192.168.x, 127.x, 169.254.x), la case « J'ai l'autorisation… » doit être cochée, sinon le scan est refusé.

Le tableau des résultats (`Output::with_grid`) s'affiche en pleine largeur sous le formulaire ; « Copier le résultat » le copie
séparé par des tabulations, prêt à coller dans un tableur.

### Outils de diagnostic réseau

Cinq utilitaires dans `crates/utilities/src/modules/network_diagnostics/`, **sans droits administrateur**.

- **Informations sur ma connexion** : nom de la machine, passerelle (box ou routeur), serveurs DNS, adresse publique, et la liste des
  cartes réseau (adresse, masque, type : privée, publique, automatique, boucle locale). Passerelle lue dans `/proc/net/route`,
  `route print -4` (Windows) ou `route -n get default` (macOS) ; DNS dans `/etc/resolv.conf` ou par PowerShell
  (`Get-DnsClientServerAddress`). L'adresse publique interroge `api.ipify.org` : la case est cochée par défaut, décochez-la pour ne
  contacter aucun site.
- **Test DNS** : demande l'adresse d'un nom de site à votre serveur (champ facultatif, ex. votre Pi-hole), aux DNS de la machine
  et à Cloudflare, Google, Quad9, OpenDNS, et compare réponses et temps. Un serveur qui répond `0.0.0.0` ou « inconnu » alors que
  les autres trouvent le site est signalé « Bloqué ». La requête DNS (UDP, type A) est écrite à la main, sans dépendance.
- **Test de latence et de débit** : connexions TCP (port 443) vers Cloudflare, Google DNS, Google, Wikipédia et un serveur de votre
  choix ; min, moyenne, max, instabilité, pertes, verdict. Ce n'est pas un `ping` (qui demanderait des droits ou l'analyse d'une
  sortie traduite). Case facultative « débit descendant » : télécharge jusqu'à 25 Mo (15 s au plus) depuis Cloudflare ; le débit montant
  n'est pas mesuré.
- **Traceroute** : enveloppe de `tracert` (Windows), `traceroute` ou `tracepath` (Linux, macOS). Seuls les nombres et adresses sont lus,
  donc la langue du système n'a pas d'importance. Le nom saisi ne peut jamais devenir une option de la commande.
- **Wake-on-LAN** : paquet magique (6 × `FF` puis 16 fois l'adresse MAC, envoyé 3 fois en UDP) vers l'adresse de diffusion et le port
  choisis (255.255.255.255 et 9 par défaut). Accepte `AA:BB:CC:DD:EE:FF`, `aa-bb-…`, `aabb.ccdd.eeff`. La machine doit avoir
  Wake-on-LAN activé (BIOS et carte réseau) ; l'outil ne peut pas savoir si elle a démarré.

Tests : lecteurs de passerelle et de DNS sur des sorties réelles des trois systèmes, requête DNS contre un faux serveur UDP (réponses
compressées, NXDOMAIN, silence, paquets étrangers ou tronqués), latence et débit contre des serveurs locaux, paquet magique reçu par
une vraie socket, lecture de lignes de `tracert`, `traceroute` et `tracepath`. Dans l'application réelle : un faux Pi-hole, un serveur
TCP et un récepteur Wake-on-LAN locaux. **Non vérifié ici** : les services externes (api.ipify.org, Cloudflare, DNS publics, pas
d'accès sortant depuis le poste de développement), `tracert` sous Windows et PowerShell pour les DNS.

### Outils disque

Quatre utilitaires dans `crates/utilities/src/modules/disk_tools/`, **sans droits administrateur**. Ils partagent `walk.rs`, un parcours
de dossiers qui **ne suit jamais les liens symboliques ni les jonctions** (pas de boucle, pas de sortie du dossier choisi).

- **Vérificateur d'intégrité de fichier** : champ « fichier » (saisie + « Parcourir… »), calcule SHA-256, SHA-1 et MD5 par blocs
  (barre de progression). Si vous collez l'empreinte publiée par le site, le verdict est « IDENTIQUE » ou « DIFFÉRENT » (l'algorithme est
  reconnu à la longueur ; espaces et majuscules ignorés).
- **Analyseur d'espace disque** : taille de chaque sous-dossier et des fichiers directs, du plus gros au plus petit, et les 10 plus gros
  fichiers. Boutons : « Ouvrir le dossier coché », « Dossier parent », « Actualiser ».
- **Nettoyeur de fichiers temporaires** : emplacements fixes par système, cochés ou non selon le risque. Windows : `%TEMP%`,
  `Windows\Temp`, miniatures, cache internet, rapports d'erreurs (cochés) ; caches de Chrome, Edge et Firefox (non cochés, à
  fermer avant). Linux : `/tmp` et miniatures (cochés), `~/.cache` (non coché). macOS : journaux (coché), `~/Library/Caches` (non coché).
  Ne retient que les **fichiers ordinaires modifiés il y a plus de N heures** (24 par défaut) : un fichier récent n'est jamais touché.
  Le nom des emplacements vient d'une liste fermée, jamais de la saisie. Confirmation avant suppression, bilan en octets libérés.
- **Détecteur de doublons** : regroupe par taille, puis par empreinte des 64 premiers Kio, puis par empreinte complète (SHA-256).
  Vous cochez les copies à supprimer ; **la dernière copie d'un contenu n'est jamais supprimée** : à la suppression, chaque fichier
  est recalculé et il doit exister un autre fichier identique non supprimé, sinon il est épargné et signalé.

Tests : empreintes connues (`abc`, fichier vide), verdicts, tailles agrégées et liens ignorés, fichiers récents épargnés,
emplacements hors liste refusés, doublons (contenus voisins mais différents, copie modifiée entre l'analyse et la suppression,
« tout cocher » qui laisse un exemplaire). Dans l'application réelle (`e2e_disk.py`) : parcours complet des quatre outils.
**Non vérifié ici** : les emplacements réels de Windows et de macOS (seul Linux a été exercé).

### Audit de sécurité

`crates/utilities/src/modules/security_audit/`. Contrôle la configuration de la machine **en lecture seule** : rien n'est modifié,
rien n'est envoyé sur internet. Chaque point faible est affiché avec sa gravité (Critique, Élevée, Moyenne, Faible), un constat et
**la marche à suivre pour le corriger** ; l'outil ne corrige rien lui-même, pour qu'aucun réglage ne change sans que vous le décidiez.
Résultat exportable en PDF. Case « Afficher aussi les contrôles réussis ».

- **Windows** (un script PowerShell en lecture seule, `windows.rs`) : protection en temps réel et définitions de Defender, pare-feu
  (domaine, privé, public), UAC, SMBv1, Bureau à distance et NLA, compte Invité, ouverture de session automatique, Secure Boot, âge de
  la dernière mise à jour, BitLocker.
- **Linux** (`linux.rs`) : ASLR, pare-feu (ufw, firewalld), SSH (connexion root, mots de passe, y compris `sshd_config.d`), comptes
  sans mot de passe, droits de `/etc/shadow` et `/etc/passwd`, redémarrage en attente.
- **Tous les systèmes** (`ports.rs`) : ports TCP en écoute sur toutes les interfaces (liste de services risqués : Telnet, FTP, SMB,
  RDP, VNC, bases de données, Redis, Docker non chiffré…). Lu dans `/proc/net/tcp`, `netstat -ano` (indépendant de la langue) ou
  `netstat -an` (macOS). Sous macOS, seuls les ports sont contrôlés.
- **« Non vérifié »** : le système n'a pas répondu (souvent faute de droits administrateur). Ce n'est jamais présenté comme « Conforme ».

Limites : ce n'est ni un antivirus ni un scanner de vulnérabilités logicielles (pas de recherche de CVE dans les programmes installés) ;
il vérifie des réglages courants. Les contrôles se testent avec un faux système (`host.rs`) : mêmes tests sur n'importe quel OS.

Tests : 16 (chaque contrôle en version défaillante, saine et « non vérifiée », lecture des ports sur des sorties réelles Linux / Windows
en français / macOS, ordre et filtrage du rapport, correction fournie pour chaque problème, `sshd_config.d`). Dans l'application
réelle (`e2e_audit.py`) : liste, rapport, case des contrôles réussis. **Non vérifié ici** : le script PowerShell sur un vrai Windows
(syntaxe et sorties des commandes `Get-MpComputerStatus`, `Get-NetFirewallProfile`, etc.), et tout contrôle sous macOS.

### Fiche de la machine et gestionnaire de démarrage

- **Fiche de la machine** (`machine_info.rs`, bibliothèque `sysinfo`) : nom, système et version, noyau, architecture, durée depuis
  le démarrage, processeur (modèle, cœurs physiques et logiques, fréquence), mémoire et mémoire d'échange, tableau des disques (type,
  système de fichiers, total, libre, occupé) et températures quand le système les expose (rarement sous Windows). Exportable en PDF.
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

Tests : 2 tests de la fiche (dont un sur la vraie machine), 10 du gestionnaire (fichiers `.desktop`, entrée système surchargée sans être
modifiée, indicateur GNOME, insertion avant une autre section, noms dangereux, échecs partiels). Dans l'application réelle
(`e2e_startup.py`, vrai dossier `autostart`) : désactivation, réactivation, fichier système intact. **Non vérifié ici** : tout le côté
Windows (registre `StartupApproved`), qui n'est compilé que par la CI.

### Désinstalleur de programmes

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
5. Pour un programme **déjà désinstallé** depuis longtemps : choisissez « Chercher les restes d'un programme déjà désinstallé »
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
clés protégées). La compilation avec `--features uninstaller-fixture` (jamais activée dans les installateurs) permet de lancer
l'application réelle sous Linux sur ce faux système, pour tester l'interface de bout en bout. Le code qui lit le vrai registre
(`system/windows.rs`, crate `winreg`) ne peut être vérifié que par la compilation GitHub : il n'a pas été essayé sur un vrai Windows.

### Traducteur

Dossier `crates/utilities/src/modules/translator/`. Traduit un texte entre **65 langues**, des plus parlées au monde
(anglais, chinois mandarin, hindi, espagnol, français, arabe, bengali, portugais, russe, ourdou, indonésien, allemand, japonais…)
à des langues moins répandues (liste dans `languages.rs`, classée par nombre de locuteurs).

- Champs : texte, langue d'origine (« Détecter la langue » par défaut), langue de destination (français par défaut),
  adresse e-mail facultative.
- **Service utilisé** : [MyMemory](https://mymemory.translated.net), gratuit, sans compte ni clé. **Internet est nécessaire** et le texte
  saisi est envoyé à ce service. D'après sa documentation, la limite gratuite est de l'ordre de quelques milliers de caractères par jour
  sans adresse e-mail, et nettement plus haute en en indiquant une (champ facultatif) ; quand elle est atteinte, un message l'explique.
  La qualité est correcte pour des phrases courantes, moins bonne que les grands services payants.
- Les textes jusqu'à 10 000 caractères sont découpés en morceaux de 450 octets (limite du service), coupés entre les phrases ;
  la mise en page (sauts de ligne, espaces) est conservée et la barre de progression indique « partie N sur M ».
- Pour les essais, la variable d'environnement `MULTITOOL_TRANSLATE_URL` remplace l'adresse du service.
- **Non vérifié** : un appel réel au service MyMemory (le poste de développement n'a pas accès à internet en dehors de quelques sites) ;
  le format des réponses est celui de sa documentation et testé contre un faux serveur local.

## Pour les développeurs

> **Règle de maintenance** : ce README est mis à jour à chaque nouvelle tâche ou modification du code.
> Chaque changement ajoute une entrée datée dans le [journal des modifications](#journal-des-modifications),
> et les sections concernées (architecture, tableaux « Les outils en un coup d'œil » et « Liste des identifiants », etc.) sont corrigées dans la foulée.

### Principe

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

### Structure du projet

```
multitool/
├── Cargo.toml                  Espace de travail Rust (4 crates)
├── package.json                Outil de compilation Tauri (npm run dev / build)
├── crates/
│   ├── core/                   Contrat des utilitaires et registre (sans interface)
│   ├── export/                 Export d'un résultat en PDF (police DejaVu intégrée, voir plus bas)
│   └── utilities/
│       ├── build.rs            Découverte automatique des modules
│       └── src/modules/        ← un fichier (ou un dossier) par utilitaire
│           ├── video_downloader/   Exemple d'utilitaire en plusieurs fichiers
│           ├── disk_tools/         Empreintes, espace disque, fichiers temporaires, doublons (parcours sûr commun)
│           ├── startup_manager/    Programmes lancés au démarrage (Linux : .desktop ; Windows : registre)
│           ├── security_audit/     Audit de sécurité (lecture seule) : contrôles Windows / Linux, ports, faux système de test
│           ├── machine_info.rs     Fiche de la machine (un utilitaire = un seul fichier)
│           └── program_uninstaller/ Désinstalleur (Windows) : liste, restes, suppression, faux système de test
├── src-tauri/                  Application de bureau (fenêtre, commandes, dialogue de choix de dossier, icônes)
│   ├── tauri.conf.json         Nom, fenêtre, sécurité, formats d'installeurs
│   ├── capabilities/           Permissions de la fenêtre
│   ├── icons/                  Icônes générées depuis le logo (Windows, macOS, Linux)
│   └── installer/              Bandeaux de l'assistant d'installation Windows
├── ui/                         Interface graphique (aucune étape de build)
│   ├── index.html
│   ├── css/style.css           Thèmes clair / sombre / contraste élevé
│   ├── img/logo.svg            Logo affiché en haut à gauche
│   └── js/                     app.js (interface), theme.js (thèmes)
├── logos/                      12 propositions de logo (SVG et PNG) ; le n° 9 est utilisé
├── scripts/                    set-logo.mjs (changer de logo), installer-images.py (bandeaux)
├── .github/workflows/build.yml Compilation Windows, Linux et macOS
└── CLAUDE.md                   Rappel de la règle de mise à jour du README
```

### Liste des identifiants des utilitaires

| Identifiant | Nom | Catégorie | Rôle |
|---|---|---|---|
| `video_downloader` | Téléchargeur de vidéo | Internet | Télécharge une vidéo depuis un lien, avec barre d'avancement (voir ci-dessous) |
| `network_scanner` | Scanner de réseau | Réseau | Liste les machines allumées d'un réseau (`192.168.1.0/24`), avec nom et adresse MAC |
| `port_scanner` | Scanner de ports | Réseau | Teste les ports TCP d'une machine (de quelques ports aux 65 535) et liste les ports ouverts |
| `connection_info` | Informations sur ma connexion | Réseau | Cartes réseau, passerelle, serveurs DNS, adresse publique |
| `dns_test` | Test DNS | Réseau | Compare réponse et vitesse de plusieurs serveurs DNS (détecte un blocage Pi-hole) |
| `latency_test` | Test de latence et de débit | Réseau | Latence TCP (min, moyenne, max, instabilité, pertes) et débit descendant |
| `traceroute` | Traceroute | Réseau | Chemin jusqu'à un site, saut par saut |
| `wake_on_lan` | Wake-on-LAN | Réseau | Allume un PC du réseau avec son adresse MAC |
| `program_uninstaller` | Désinstalleur de programmes | Système | Désinstalle un programme puis cherche et supprime ses restes (Windows uniquement, voir ci-dessous) |
| `machine_info` | Fiche de la machine | Système | Système, processeur, mémoire, disques et place libre, températures |
| `startup_manager` | Gestionnaire de démarrage | Système | Désactive / réactive les programmes lancés à l'ouverture de session (Windows et Linux) |
| `security_audit` | Audit de sécurité | Sécurité | Contrôle pare-feu, antivirus, chiffrement, accès à distance, ports ouverts… et explique comment corriger (lecture seule) |
| `file_hash` | Vérificateur d'intégrité de fichier | Fichiers | SHA-256, SHA-1, MD5 d'un fichier, comparés à l'empreinte publiée |
| `disk_usage` | Analyseur d'espace disque | Fichiers | Ce qui occupe la place dans un dossier, du plus gros au plus petit |
| `temp_cleaner` | Nettoyeur de fichiers temporaires | Fichiers | Liste et supprime caches et fichiers temporaires anciens |
| `duplicates` | Détecteur de doublons | Fichiers | Trouve les fichiers identiques et supprime les copies en trop |
| `translator` | Traducteur | Texte | Traduit un texte entre plus de 60 langues, avec détection de la langue d'origine (internet requis) |

**Règle de travail** : aucun utilitaire n'est ajouté sans l'accord préalable de l'utilisateur (voir `CLAUDE.md`).

### Ajouter un utilitaire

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

Un fichier peut enregistrer plusieurs utilitaires (plusieurs appels à `registry.register`).
Un utilitaire plus gros peut vivre dans un dossier `modules/mon_utilitaire/mod.rs`.

#### Types de champs

| Constructeur | Composant affiché | Lecture dans `run` |
|---|---|---|
| `Field::text(id, libellé)` | Ligne de texte | `input.string("id")` |
| `Field::textarea(id, libellé)` | Zone de texte multiligne | `input.string("id")` |
| `Field::number(id, libellé)` | Nombre (`.range(min, max)` pour borner) | `input.number("id")` |
| `Field::select(id, libellé, &[(valeur, texte)])` | Liste de choix | `input.string("id")` |
| `Field::checkbox(id, libellé)` | Case à cocher | `input.bool("id")` |
| `Field::folder(id, libellé)` | Dossier : saisie + bouton « Parcourir… » (Téléchargements par défaut) | `input.string("id")` |
| `Field::file(id, libellé)` | Fichier : saisie + bouton « Parcourir… » (choix d'un fichier) | `input.string("id")` |

Options chaînables : `.placeholder("…")`, `.default_value(json!(…))`, `.optional()`.

#### Bouton à côté d'un champ

`Field::text(…).with_action("id_action", "Libellé du bouton")` affiche un bouton à côté du champ. Au clic, l'interface appelle
la méthode `field_action(&self, action, input)` de l'utilitaire (avec les valeurs actuelles du formulaire) et remplace la valeur du
champ par `ActionOutcome { value, message }` ; le message s'affiche sous le champ et est annoncé aux lecteurs d'écran.
Exemple : « Ajouter mes réseaux » du scanner de réseau.

#### Tableau à cocher et actions

`Output::default().with_selection(selection)` affiche un tableau dont on coche des lignes, avec des boutons (`ResultAction`).
`Selection::new("Titre", &["Col A", "Col B"])`, `selection.push(clé, cellules, coché)`, `selection.actions = vec![
ResultAction::new("id", "Libellé").selecting(1, Some(1)).confirm("Question ({n} éléments) ?").danger()]`.
Au clic, l'interface appelle `Utility::result_action(action, clés_cochées, contexte, saisies, progression)` qui renvoie un nouveau
résultat. `selection.context` est un texte libre renvoyé tel quel (ex. le programme concerné). Les boutons se désactivent hors des
bornes `min`/`max`, l'état des cases est gardé avec la mémoire de session, et la boîte de confirmation est intégrée à l'interface
(accessible, focus sur « Annuler »). Le contenu du tableau part aussi dans l'export PDF et la copie.

#### Types de résultats

- `Output::text("…")` : texte affiché dans l'afficheur (police à chasse fixe).
- `Output::table(vec![("libellé", "valeur"), …])` : lignes libellé / valeur.
- `Grid::new(&["Colonne A", "Colonne B"])` puis `grid.push(vec![…])` et `output.with_grid(grid)` : tableau à colonnes (liste de machines, de ports…). Les lignes restent toujours rectangulaires. Se combine avec `Output::table(…)` et `.with_text(…)`.
- En cas de problème de saisie : `Err(UtilityError::InvalidInput("message clair"))`. Le message est affiché tel quel.

Les utilitaires s'exécutent hors du thread de l'interface : un calcul long ne fige pas la fenêtre.

#### Afficher une barre de progression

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

### Compiler et lancer

#### Prérequis

- [Rust](https://rustup.rs) (version stable récente)
- [Node.js](https://nodejs.org) 20 ou plus (uniquement pour l'outil `tauri`, l'interface n'a pas d'étape de build)
- **Windows** : WebView2 (déjà présent sur Windows 11) et les outils de compilation C++ de Visual Studio
- **Linux** : `libwebkit2gtk-4.1-dev build-essential libxdo-dev libssl-dev libayatana-appindicator3-dev librsvg2-dev`
- **macOS** : les outils en ligne de commande Xcode (`xcode-select --install`)

#### Commandes

```bash
npm install        # une seule fois
npm run dev        # lance l'application en mode développement
npm run build      # produit l'exécutable et les installeurs de la plateforme courante
npm test           # tests du noyau et des utilitaires (sans dépendances système)
```

### Compilation Windows / Linux / macOS

Un exécutable ne peut pas se compiler pour un autre système depuis le sien : chaque version est produite
sur son propre système. Le workflow `.github/workflows/build.yml` le fait automatiquement sur GitHub
(Windows en premier, puis Linux et macOS), à chaque envoi de code, sur les trois systèmes en parallèle.

| Système | Fichiers produits |
|---|---|
| Windows | Installateur `Multitool_<version>_x64-setup.exe` (voir [Installer sur Windows](#installer-sur-windows)) |
| Linux | `.AppImage`, `.deb`, `.rpm` |
| macOS | `.dmg` (processeurs Intel et Apple, version universelle) |

Les fichiers se récupèrent dans l'onglet **Actions** du dépôt GitHub, rubrique *Artifacts*
de l'exécution (`multitool-windows`, `multitool-linux`, `multitool-macos`).
On peut aussi lancer la compilation à la main (bouton « Run workflow »).

Pour ne compiler que Windows pour l'instant, supprimer les blocs `linux` et `macos` de la matrice
dans `.github/workflows/build.yml`.

Les versions macOS ne sont pas signées : voir [Installer sur macOS](#installer-sur-macos) pour l'ouvrir la première fois.
De même, Windows peut afficher un avertissement SmartScreen tant que l'exécutable n'est pas signé.

### Logo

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

### Tests

`cargo test` vérifie :

- le registre (exécution, identifiant inconnu, identifiants en double) ;
- chaque utilitaire (cas normaux, accents, saisies invalides) ;
- que tous les utilitaires déclarent des métadonnées valides (identifiant correct, champs sans doublon) ;
- la progression (ordre des mises à jour, valeurs bornées, utilitaires sans progression) et le champ dossier ;
- le téléchargeur de vidéo, contre un serveur HTTP local lancé par les tests (téléchargement et progression,
  redirection, page web, lien introuvable, serveur injoignable, noms de fichiers dangereux, fichiers déjà présents)
  et un faux yt-dlp ; un essai avec le vrai yt-dlp est lancé en plus quand il est installé.
  Aucun accès à internet n'est nécessaire ;
- les scanners : lecture des réseaux (CIDR, plages, listes, limites), des ports et de la table ARP (formats Linux, macOS et Windows),
  détection d'une machine et de ports ouverts / fermés avec bannière contre des serveurs locaux, balayage des 65 535 ports,
  refus des adresses publiques sans autorisation, progression jusqu'à 100 % ;
- le tableau de résultats du noyau (`Grid`, compatibilité avec les anciens résultats) ;
- le désinstalleur (voir sa section) ;
- les outils de diagnostic réseau (voir leur section) ;
- l'audit de sécurité (voir sa section) ;
- les outils disque, la fiche de la machine et le gestionnaire de démarrage (voir leurs sections).

## Journal des modifications

Une entrée par tâche ou modification, la plus récente en premier.

### 2026-12-05 (réorganisation)

- **README réorganisé pour un lecteur qui arrive sur le dépôt** : présentation et logo, sommaire, [Les outils en un coup d'œil](#les-outils-en-un-coup-dœil) (tableaux par famille avec systèmes concernés), [Installation](#installation) (Windows, Linux, macOS, avec où télécharger), [Utilisation](#utilisation), [Détail des outils](#détail-des-outils), puis tout ce qui concerne le code dans [Pour les développeurs](#pour-les-développeurs) (principe, structure, identifiants, ajout d'un utilitaire, compilation, CI, logo, tests), et le journal en dernier. Contenu conservé : seuls les titres, l'ordre, l'introduction et un tableau regroupé par famille ont changé ; « Installateur Windows » devient « Installer sur Windows » (avec l'avertissement SmartScreen), le nom de fichier de l'installateur n'est plus figé à 0.1.0. Liens internes vérifiés (66, aucun cassé).

### 2026-12-05

- **README : installation sur Linux et sur macOS** (jusqu'ici seul Windows était décrit). Deux nouvelles sections : formats `.deb`, `.rpm`, `.AppImage` avec commandes d'installation, de désinstallation et dépendances ; `.dmg` universel avec la procédure de premier lancement selon la version de macOS (Sonoma et avant, Sequoia et après, alternative en terminal) ; outils disponibles par système ; limites de vérification indiquées. Documentation seulement, aucun code modifié.

### 2026-12-04 (version 0.5.0)

- **Audit de sécurité** (demandé par l'utilisateur) : contrôle en lecture seule des réglages de la machine (Windows, Linux ; ports sur les trois systèmes) avec gravité et marche à suivre pour chaque point faible. Voir [Audit de sécurité](#audit-de-sécurité). 16 tests unitaires sur faux système et essai de bout en bout.

### 2026-12-01 (version 0.4.0)

- **Six outils** (validés par l'utilisateur) : Vérificateur d'intégrité de fichier, Analyseur d'espace disque, Nettoyeur de fichiers temporaires, Détecteur de doublons, Fiche de la machine, Gestionnaire de démarrage. Voir [Outils disque](#outils-disque) et [Fiche de la machine et gestionnaire de démarrage](#fiche-de-la-machine-et-gestionnaire-de-démarrage). Nouveau type de champ `Field::file` (bouton « Parcourir… » pour un fichier). 12 tests ajoutés pour la fiche et le démarrage, plus ceux des outils disque ; essais de bout en bout dans l'application réelle.

### 2026-12-01

- **Cinq outils réseau** (version 0.3.0, validés par l'utilisateur) : Informations sur ma connexion, Test DNS, Test de latence et de débit, Traceroute, Wake-on-LAN. Voir [Outils de diagnostic réseau](#outils-de-diagnostic-réseau). 19 tests unitaires et un essai de bout en bout dans l'application réelle (faux Pi-hole, serveur TCP et récepteur Wake-on-LAN locaux).

- **Désinstalleur de programmes** (version 0.2.0) : voir [Désinstalleur de programmes](#désinstalleur-de-programmes) et [Tableau à cocher et actions](#tableau-à-cocher-et-actions). Nouveau mécanisme générique (`Selection`, `ResultAction`, `Utility::result_action`, commande `result_action`, boîte de confirmation intégrée, cases dessinées lisibles dans les 4 modes). Vérifié : 10 tests unitaires et de flux sur un faux système, et l'application réelle de bout en bout sur ce faux système (liste, annulation, désinstallation simulée, restes cochés ou non, suppression, sauvegarde du registre, voisins intacts, mémoire de session, contraste élevé). **Non vérifié** : le code Windows réel (registre, `cmd /C start /wait`), seulement compilé par GitHub.
- **Utilitaires validés par l'utilisateur** (à venir, un par un) : nettoyeur de fichiers temporaires, analyseur d'espace disque, détecteur de doublons, gestionnaire de démarrage, fiche de la machine, vérificateur d'intégrité de fichier.

- (Étape intermédiaire, remplacée par l'entrée ci-dessus) **Désinstalleur, socle** : le socle générique est posé dans le noyau (`Selection`, `SelectableRow`, `ResultAction`, `Utility::result_action`, commande `result_action`, export PDF du tableau sélectionnable) et les briques du futur utilitaire sont écrites dans `modules/program_uninstaller/` (dossier ignoré tant qu'il n'a pas de `mod.rs`). Rien n'est encore branché ni testé de bout en bout.
- **Correction** du bouton « Ajouter mes réseaux » : il n'ajoute plus un réseau qui ferait dépasser les 4096 machines par scan (cas révélé par la compilation GitHub).

### 2026-11-30 (version 0.1.3)

- **Mémoire de session et historique** : voir [Interface et modes d'affichage](#interface-et-modes-daffichage). Les résultats et les saisies de chaque utilitaire sont conservés en mémoire quand on change d'onglet (10 exécutions par utilitaire, uniquement en mémoire de la fenêtre, effacés à la fermeture). Vérifié dans l'application réelle : résultat identique au retour, saisies conservées, scan lancé puis quitté retrouvé dans le bon onglet sans écraser l'autre, limite de 10, rien dans le stockage du disque, menu lisible en thème sombre.
- **Bouton « Ajouter mes réseaux »** dans le scanner de réseau : voir [Scanner de réseau](#scanner-de-réseau-et-scanner-de-ports) et [Bouton à côté d'un champ](#bouton-à-côté-dun-champ) (mécanisme générique : `Field::with_action`, `Utility::field_action`, commande `field_action`). 5 tests unitaires (interfaces ignorées, doublons, réseau trop grand, conservation de la saisie, validité des cibles) + test dans l'application réelle.

### 2026-11-25

- **Exporter en PDF** (version 0.1.2) : voir [Exporter un résultat en PDF](#exporter-un-résultat-en-pdf). Demandé parce que le texte copié puis collé dans une note ou un document s'alignait mal ; réclamé « directement », donc le PDF est écrit par l'application après une boîte « Enregistrer sous », avec repli sur l'impression pour les écritures que le moteur ne sait pas assembler. Nouveau crate `crates/export`. Vérifié : 5 tests du crate (dont la détection des écritures non gérées : l'arabe a des glyphes dans la police mais serait écrit faussement), PDF réels avec les données d'un scan de 11 machines et de 95 machines (3 pages), titre des métadonnées sans accent cassé, et l'application réelle de bout en bout (enregistrement, annulation, repli chinois, lisibilité du bouton dans les 4 modes d'affichage).

### 2026-11-24

- **Version 0.1.1** : toutes les compilations produisaient le même nom de fichier (`Multitool_0.1.0_x64-setup.exe`), ce qui rendait impossible de savoir si l'on avait installé la dernière. Le numéro de version est relevé à chaque changement visible ; le nom du fichier (`Multitool_0.1.1_x64-setup.exe`) indique la version. Le numéro s'affiche aussi dans « Applications installées » de Windows.
- **Utilitaires de texte supprimés** à la demande de l'utilisateur : « Statistiques de texte » et « Convertisseur de casse » (ajoutés au départ comme simples exemples) sont retirés complètement (code, tests, documentation). Nouvelle règle dans `CLAUDE.md` : **demander l'avis de l'utilisateur avant d'ajouter tout utilitaire**.
- **Traducteur** (catégorie Texte) : voir [Traducteur](#traducteur). 65 langues, détection automatique de la langue d'origine, découpage des longs textes avec barre de progression, quota et pannes expliqués en français. Testé contre un faux service MyMemory local (accents, émojis, caractères spéciaux, textes longs, quota, panne, service injoignable).
- **Récupération de l'installateur simplifiée** : le zip de l'artefact `multitool-windows` contenait le `.exe` au fond de sous-dossiers (`release/bundle/nsis/`), difficile à trouver. Le workflow copie maintenant les installateurs dans un dossier à plat : le `.exe` est à la racine du zip.
- **Test complet dans l'application réelle** (pilotée par WebDriver, 5 utilitaires, 4 modes d'affichage) : environ 85 contrôles, tous réussis après les corrections ci-dessous. Couvre la liste et la recherche, les deux scanners (réseau local, plage, adresse publique refusée, saisies invalides, barre de progression qui avance sans reculer, bannière lue, 65 535 ports en 0,4 s en local), le téléchargeur de vidéo (23 contrôles, fichier identique à la source) et le contraste mesuré du tableau dans les 4 modes.
- **Corrigé** : (1) en mode contraste élevé, le bouton « Contraste élevé » devenait illisible quand la souris le survolait (fond écrasé par le survol générique des boutons, texte de la même couleur) ; (2) après un tableau de résultats suivi d'une erreur, la mise en page « tableau pleine largeur » restait active ; (3) le scanner de réseau affiche maintenant un avertissement quand presque toutes les adresses semblent répondre sans aucun ping (un pare-feu ou un proxy répond alors à la place des machines : constaté sur le poste de test, où un réseau inexistant paraissait entièrement actif). 88 tests, clippy et mise en forme propres.

### 2026-11-23

- **Scanner de réseau et scanner de ports** (catégorie Réseau, dossier `network_tools/`) : voir [Scanner de réseau et scanner de ports](#scanner-de-réseau-et-scanner-de-ports). Le noyau gagne `Grid` / `Output::with_grid` (tableau à colonnes) et l'interface l'affiche en pleine largeur, focalisable au clavier, copiable vers un tableur ; vérifié dans les quatre modes d'affichage (une première version coupait les colonnes dans le panneau étroit : le tableau passe maintenant sous le formulaire). Vérifié : 87 tests, clippy et mise en forme propres. Le `ping` n'existe pas sur le poste de développement : le chemin « ping » n'a pas été essayé en réel, la détection par TCP et ARP l'a été.
- **Logo et installateur Windows** : 12 logos dessinés (SVG, PNG et planche de présentation, retouchés après contrôle visuel, lisibilité vérifiée à 64, 32 et 16 px). Le **n° 9 « outils croisés »** est retenu et appliqué : icônes Windows, macOS et Linux (`icon.ico` de 16 à 256 px), coin haut gauche de l'interface, bandeaux de l'assistant d'installation. `npm run logo` change de logo en une commande (essayé : passage au n° 5 puis retour, icônes strictement identiques) ; `src-tauri/app-icon.png`, l'ancienne source d'icône, est supprimé.
- **Installateur** : NSIS configuré en français, installation sans droits administrateur, bandeaux au logo ; le workflow ne produit plus que le `-setup.exe` pour Windows (plus de `.msi` ni de `multitool.exe` seul) et le joint à une version GitHub quand on publie une étiquette `vX.Y.Z`. Vérifié : configuration acceptée par Tauri (une clé inconnue est refusée, donc les clés utilisées sont valides), workflow YAML valide, 54 tests, clippy propre, test complet dans l'application réelle (23 contrôles).
- **Compilation Windows vérifiée** : le projet est sur GitHub (`LecyonM/multitool`) ; la compilation Windows (installateur NSIS `-setup.exe`, 2,7 Mo) et la compilation Linux ont réussi sur GitHub Actions, tests inclus. Récupération de l'installateur : onglet *Actions* du dépôt, exécution la plus récente, artefact `multitool-windows` ; ou, plus simple, publier une version `v0.1.0` (page *Releases* du dépôt) : le workflow y joint le `.exe`. Non essayé : lancement de l'installateur sur un vrai Windows.

### 2026-11-22

- **Téléchargeur de vidéo** (catégorie Internet) : liens directs téléchargés par Multitool, pages de sites vidéo confiées à yt-dlp s'il est installé ; fichier `.part` renommé à la fin, aucun écrasement, noms sûrs, dossier créé au besoin. Vérifié dans l'application réelle (pilotage par WebDriver, serveur local volontairement lent : la barre avance par étapes sans jamais reculer, fichier identique à la source au SHA-256) et avec le vrai yt-dlp sur une page contenant une vidéo. Correction trouvée à ce contrôle : un lien introuvable (404/410) était renvoyé vers yt-dlp avec un message anglais brut, ou suggérait d'installer yt-dlp ; il affiche maintenant « Lien introuvable » en français.
- **Barre d'avancement** : le noyau gagne `ProgressUpdate` et `run_with_progress` (facultatif : les utilitaires existants n'ont pas changé), la commande `run_utility` envoie la progression à l'interface par un canal, et l'afficheur montre pourcentage, barre et message, avec une barre sans pourcentage quand la durée est inconnue. Vérifiée dans les quatre modes d'affichage.
- **Champ dossier** : nouveau type `Field::folder` avec bouton « Parcourir… » (plugin de dialogue Tauri), dossier Téléchargements par défaut, dernier dossier mémorisé par utilitaire.
- **README** : rédaction initiale (principe, structure, guide d'ajout d'un utilitaire, thèmes, compilation) et ajout de `CLAUDE.md` pour rappeler la règle de mise à jour.
- **Compilation multiplateforme** : workflow GitHub Actions en matrice (Windows, Linux, macOS) précédé d'une étape de tests ; jeu d'icônes généré depuis `src-tauri/app-icon.png` ; scripts `npm run dev / build / test`.
- **Interface graphique** : liste d'utilitaires avec recherche, formulaires générés depuis les déclarations Rust, afficheur de résultat avec copie, thèmes clair / sombre / automatique, mode contraste élevé combinable (4 combinaisons), accessibilité clavier et lecteurs d'écran. Correction d'un défaut d'affichage repéré au contrôle visuel : le bouton « Copier le résultat » restait visible en cas d'erreur.
- **Utilitaires d'exemple** : « Statistiques de texte » et « Convertisseur de casse ». Correction du comptage des mots : un signe de ponctuation isolé (« ? », « ! ») n'est plus compté comme un mot.
- **Architecture** : espace de travail Rust en trois crates (`core`, `utilities`, `src-tauri`), contrat `Utility`, registre, découverte automatique des modules par `build.rs` (vérifiée avec un module temporaire, fichier et dossier).
