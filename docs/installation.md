# Installation

Guide complet pour Windows, Linux et macOS. Retour à l'[accueil](../README.md).

**Sommaire**

- [Où télécharger](#où-télécharger)
- [Installer sur Windows](#installer-sur-windows)
- [Installer sur Linux](#installer-sur-linux)
- [Installer sur macOS](#installer-sur-macos)
- [Vérifier un téléchargement (installateurs non signés)](#vérifier-un-téléchargement-installateurs-non-signés)
- [Capture de paquets : Npcap, libpcap et droits](#capture-de-paquets-npcap-libpcap-et-droits)
- [Mises à jour](#mises-à-jour)

## Où télécharger

Les installeurs sont produits automatiquement par GitHub à chaque modification du code. Pour les télécharger :

1. Ouvrir l'onglet **Actions** du dépôt, puis la dernière exécution « Compilation » terminée avec succès (coche verte).
2. En bas de la page, rubrique **Artifacts**, télécharger l'archive de votre système : `multitool-windows`, `multitool-linux` ou `multitool-macos`, puis la décompresser.
3. Pour une version étiquetée (ex. `v0.5.0`), les mêmes fichiers sont aussi dans l'onglet **Releases**, avec un lien direct.

## Installer sur Windows

Lancer `Multitool_<version>_x64-setup.exe` et suivre l'assistant, en français. Aucun droit administrateur n'est demandé : le programme s'installe pour l'utilisateur courant. L'installateur n'est **pas signé** (une signature de code est un service payant, que ce projet n'utilise pas) : Windows SmartScreen peut donc afficher « Windows a protégé votre ordinateur » avec un éditeur inconnu, et cela peut se reproduire à chaque nouvelle version. Cliquer sur **Informations complémentaires**, puis **Exécuter quand même**. Pour désinstaller : Paramètres > Applications > Multitool.

Sur un PC où **Smart App Control** est activé (Windows 11, Sécurité Windows > Contrôle des applications et du navigateur), ce contournement n'existe pas : Windows refuse tout programme non signé qu'il ne connaît pas, sans permettre d'en autoriser un seul. Il faut alors désactiver complètement Smart App Control (selon la version de Windows, le réactiver peut ensuite être impossible sans réinitialiser Windows), ou compiler soi-même (voir le [guide du développeur](developpement.md)). Avant d'exécuter un installateur non signé, [vérifier sa somme de contrôle](#vérifier-un-téléchargement-installateurs-non-signés).

Les réglages de l'installateur et sa compilation sont décrits dans le [guide du développeur](developpement.md#installateur-windows).

## Installer sur Linux

Les fichiers se récupèrent dans l'artefact `multitool-linux` (onglet *Actions* de GitHub, dernière exécution réussie, ou
*Releases* pour une version étiquetée). Trois formats sont produits, **compilés sous Ubuntu 22.04** : ils demandent donc une
distribution au moins aussi récente (Ubuntu 22.04, Debian 12, Fedora 36 ou plus). L'application utilise WebKitGTK 4.1 pour
l'affichage.

### Une seule commande (Ubuntu, Debian, Linux Mint…)

```bash
curl -fsSL https://lecyonm.github.io/multitool/install.sh | sudo sh
```

Cette commande ajoute une fois pour toutes le dépôt APT signé de Multitool, puis installe le paquet. Ensuite, c'est le fonctionnement
habituel : `sudo apt install multitool` pour (ré)installer, **`sudo apt update && sudo apt upgrade` pour les mises à jour**,
`sudo apt remove multitool` pour désinstaller. Attention : APT distingue les majuscules, le nom du paquet est `multitool` en minuscules.
Seule l'architecture 64 bits (amd64) est proposée. À la main, sans le script :

```bash
sudo install -d -m 0755 /etc/apt/keyrings
sudo curl -fsSL https://lecyonm.github.io/multitool/key.gpg -o /etc/apt/keyrings/multitool.gpg
echo "deb [arch=amd64 signed-by=/etc/apt/keyrings/multitool.gpg] https://lecyonm.github.io/multitool stable main" | sudo tee /etc/apt/sources.list.d/multitool.list
sudo apt update && sudo apt install multitool
```

Les paquets du dépôt sont signés (clé GPG dédiée) : APT refuse tout ce qui ne correspond pas à la signature. Le dépôt est mis à jour
automatiquement à chaque version publiée (les six dernières versions y restent disponibles).

#### Mise en service du dépôt (pour le mainteneur, une seule fois)

Le dépôt est construit par la CI (workflow « Dépôt APT ») et publié sur la branche `gh-pages`. Tant que le secret ci-dessous est absent,
la tâche affiche un avertissement et ne publie rien.

1. Créer une clé de signature **sans mot de passe** et l'exporter en **une seule ligne** (plus sûr au collage qu'un bloc de plusieurs lignes) :
   `gpg --batch --passphrase '' --quick-generate-key "Multitool APT" rsa4096 sign never`, puis
   `gpg --export-secret-keys "Multitool APT" | base64 -w0` (texte à copier, à garder confidentiel ; le bloc `gpg --armor --export-secret-keys`,
   lignes BEGIN et END comprises, est aussi accepté).
2. Sur GitHub : *Settings > Secrets and variables > Actions > New repository secret*, nom **`APT_GPG_PRIVATE_KEY`**, valeur : le texte exporté.
3. Onglet **Actions** > workflow **Dépôt APT** > **Run workflow** (ou publier une version) : la CI crée la branche `gh-pages`. Ce workflow est séparé des compilations : une plateforme lente (macOS) ne le bloque pas.
4. *Settings > Pages* : source **Deploy from a branch**, branche **`gh-pages`**, dossier `/ (root)`.

La construction du dépôt (`scripts/build-apt-repo.sh`) est testée en local avec `apt` réel : signature vérifiée, installation, version candidate.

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
  `libwebkit2gtk-4.1-0` et `libgtk-3-0` (Debian, Ubuntu) ou `webkit2gtk4.1` et `gtk3` (Fedora). Facultatif : `libayatana-appindicator3-1` (Debian, Ubuntu) ou `libayatana-appindicator-gtk3` (Fedora) pour l'icône de la zone de notification des [surveillances en arrière-plan](utilisation.md#surveillances-en-arrière-plan) ; sans elle, le reste fonctionne.
- **Données** : le logiciel n'écrit ses réglages (thème, dernier dossier choisi) que dans le dossier de données de l'utilisateur ;
  rien n'est installé hors du paquet.
- **Outils** : sans droits administrateur, tout fonctionne. Les outils qui lisent des fichiers réservés (audit de sécurité :
  `/etc/shadow`) affichent « Non vérifié » pour ce point ; le désinstalleur de programmes n'existe pas sous Linux ; le gestionnaire
  de démarrage agit sur `~/.config/autostart`. Pour le traceroute, installer `traceroute` ou `tracepath` (`sudo apt install traceroute`).
  Pour les pages de sites vidéo : `pip install yt-dlp` (voir [Téléchargeur de vidéo](outils.md#téléchargeur-de-vidéo)).
  Le **détecteur DHCP** écoute le port UDP 68 et le **récepteur syslog** le port 514 : droits administrateur sous Linux et macOS (pour le syslog, le port 5514 n'en demande pas). Le **ping continu** en mode ping ou route utilise les commandes `ping` et `traceroute` du système ; sans elles, la méthode TCP fonctionne toujours. Les notifications d'alerte du ping continu passent par le système (centre de notifications de Windows et de macOS ; sous Linux, un service de notifications du bureau, ce que fournissent GNOME, KDE et la plupart des environnements) ; sans lui, l'alerte reste affichée dans la fenêtre.
- **Compiler soi-même** : voir [Compiler et lancer](developpement.md#compiler-et-lancer) ; paquets de développement nécessaires :
  `libwebkit2gtk-4.1-dev build-essential libxdo-dev libssl-dev libayatana-appindicator3-dev librsvg2-dev`.

**Non vérifié ici** : les trois paquets sont compilés par la CI, mais je n'ai pas pu les installer sur une vraie distribution
(seul l'exécutable a été lancé et testé sous Ubuntu 24.04). Les noms de fichiers ci-dessus sont ceux relevés dans le journal de la CI
(version 0.5.0) ; les dépendances suivent les conventions de Tauri. Si une commande échoue, regardez le nom réel du fichier
téléchargé. Le zip d'un artefact GitHub fait perdre le droit d'exécution de l'AppImage : le `chmod +x` est donc indispensable.

## Installer sur macOS

Le fichier est **`Multitool_<version>_universal.dmg`**, dans l'artefact `multitool-macos` (onglet *Actions*, ou *Releases*).
Il fonctionne sur les Mac à processeur Intel **et** sur les Mac Apple (M1 et suivants) : une seule version pour les deux.

1. Ouvrir le `.dmg` (double-clic), puis **glisser Multitool dans le dossier Applications**. Éjecter ensuite le disque virtuel.
2. **Premier lancement** : l'application n'est pas notarisée par Apple (la notarisation exige un abonnement payant, que ce projet n'utilise pas ;
   elle porte seulement une signature « ad hoc », gratuite), macOS la bloque donc au premier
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
- **yt-dlp** (pages de sites vidéo) : `brew install yt-dlp` (voir [Téléchargeur de vidéo](outils.md#téléchargeur-de-vidéo)).
- **Compiler soi-même** : installer Xcode Command Line Tools (`xcode-select --install`), [Rust](https://rustup.rs) et
  [Node.js](https://nodejs.org) 20 ou plus, puis `npm install` et `npm run build -- --bundles dmg` ; le fichier est dans
  `target/release/bundle/dmg/`.

**Non vérifié ici** : aucun Mac n'était disponible. Le `.dmg` est compilé par la CI sur un Mac de GitHub, mais il n'a jamais été
ouvert ni lancé, et les étapes d'autorisation ci-dessus suivent le comportement documenté de macOS. Dites-moi ce qui diffère.
La signature « ad hoc » (v0.81.1) vise à éviter, sur les Mac Apple, le message « Multitool est endommagé et ne peut pas être ouvert » qui
touche les applications Tauri sans aucune signature ; cet effet n'a pas pu être contrôlé non plus. Si ce message apparaît quand même,
`xattr -dr com.apple.quarantine /Applications/Multitool.app` règle le problème.

## Vérifier un téléchargement (installateurs non signés)

Comme les installateurs ne sont signés ni par Microsoft ni par Apple, chaque système de la compilation publie un fichier de
**sommes de contrôle SHA-256** à côté des installateurs : `SHA256SUMS-windows.txt`, `SHA256SUMS-linux.txt`, `SHA256SUMS-macos.txt` (dans l'artefact
et dans la version GitHub). Elles permettent de vérifier que le fichier reçu est bien celui que GitHub a fabriqué, sans modification ni
téléchargement tronqué.

- **Avec Multitool** (une version déjà installée) : outil **Vérificateur d'intégrité de fichier**, champ « fichier » = l'installateur, champ
  « fichier de sommes » = le fichier `SHA256SUMS-….txt` ; le verdict doit être « IDENTIQUE ».
- **Windows** (PowerShell) : `Get-FileHash .\Multitool_<version>_x64-setup.exe` puis comparer avec la ligne du fichier de sommes.
- **Linux** : `sha256sum -c SHA256SUMS-linux.txt` dans le dossier des fichiers téléchargés.
- **macOS** : `shasum -a 256 -c SHA256SUMS-macos.txt` dans le dossier des fichiers téléchargés.

La somme de contrôle prouve l'intégrité du téléchargement, pas l'identité de l'éditeur : elle ne remplace pas une signature de code, et le
fichier de sommes vient du même endroit que l'installateur. Les installateurs ne sont signés que si le dépôt le décide un jour (voir
l'idée D2 dans [idees.md](idees.md), abandonnée tant qu'aucun service payant n'est accepté).

## Mode portable (clé USB, sans installation)

Le mode portable garde **toutes les données de Multitool à côté du programme** : réglages et apparence, historique des résultats, favoris, profils, tableau de bord, mémoire de traduction, références de « Surveillance d'un dossier ». Rien n'est écrit dans le profil de l'utilisateur de la machine, et le dossier se copie d'une clé USB à une autre. C'est pratique pour intervenir chez un tiers.

- **Windows** : télécharger `Multitool_<version>_x64-portable.zip` (artefact `multitool-windows` ou page *Releases*), le décompresser où l'on veut (clé USB, dossier de travail) et lancer `Multitool.exe`. Le fichier `portable.txt` du dossier active le mode. Windows 10 et 11 fournissent déjà le composant d'affichage (WebView2) ; sur une machine qui ne l'a pas, il faut l'installer une fois.
- **Linux** : placer un fichier vide nommé `portable.txt` **à côté du fichier `.AppImage`** (et non dans le dossier monté de l'AppImage), puis lancer l'AppImage normalement.
- **Soi-même** : le mode s'active dès qu'un fichier `portable.txt` se trouve à côté du programme, quelle que soit sa provenance (l'installation habituelle peut donc aussi être rendue portable en copiant l'exécutable dans un dossier avec ce fichier).

Les données sont dans le dossier **`Multitool-data`** créé à côté du programme (`webview/` pour l'interface, `translation_memory.json` pour la mémoire de traduction, `folder-references/` pour les références de « Surveillance d'un dossier »). Un badge « portable » s'affiche à côté du numéro de version ; survolé, il donne le chemin exact. Pour revenir au mode habituel, supprimer `portable.txt` : les données du mode portable restent dans leur dossier, sans fuite vers le profil, et elles se retrouvent dès que le fichier revient.

À savoir :

- **Mises à jour** : sous Windows, « Mettre à jour maintenant » est remplacé par « Télécharger la mise à jour » (l'installateur placerait une seconde copie ailleurs). Il suffit de remplacer `Multitool.exe` par celui de la nouvelle archive : `portable.txt` et `Multitool-data` restent. Sous Linux, la mise à jour de l'AppImage remplace le fichier en place et conserve `portable.txt` et les données.
- **Dossier non inscriptible** (clé protégée en écriture, dossier système) : Multitool le signale sur la sortie d'erreur et démarre en mode habituel plutôt que de ne pas démarrer ; le badge n'apparaît pas.
- **Sauvegardes du registre du désinstalleur** (Windows) : elles restent dans le profil de la machine, volontairement : elles concernent le registre de cette machine, pas celui de la clé.
- Les fichiers que l'on choisit soi-même (exports PDF, CSV, rapports, téléchargements) vont là où on les enregistre, pas dans `Multitool-data`.

## Capture de paquets : Npcap, libpcap et droits

Seuls les outils [Capture de paquets en direct](outils.md#capture-de-paquets-en-direct) et [Bande passante par application](outils.md#bande-passante-par-application) ont besoin de ce qui suit ; tous les autres fonctionnent sans.
Multitool ne contient pas de pilote de capture : il utilise celui du système, et l'indique clairement s'il manque.

- **Windows** : installer [Npcap](https://npcap.com) (gratuit pour un usage personnel ; sa licence interdit de l'inclure dans un autre logiciel, c'est pourquoi
  Multitool ne le livre pas). À l'installation, cocher « Support raw 802.11 » seulement si besoin et **laisser décoché « Restrict Npcap driver's access to
  Administrators only »** pour capturer sans lancer Multitool en administrateur ; sinon, lancer Multitool avec « Exécuter en tant qu'administrateur ».
- **Linux** : installer libpcap (`sudo apt install libpcap0.8`, souvent déjà présent). Capturer demande des droits : soit lancer
  `sudo multitool`, soit les donner une fois pour toutes au programme : `sudo setcap cap_net_raw,cap_net_admin=eip /usr/bin/multitool`
  (à refaire après chaque mise à jour du paquet). Sans cela, l'outil affiche « Accès refusé » avec cette marche à suivre.
- **macOS** : libpcap est déjà fourni. Les interfaces d'écoute ne sont lisibles qu'avec les droits du groupe `access_bpf` : le plus simple est
  d'installer Wireshark une fois (son assistant « ChmodBPF » règle les droits) ou de lancer Multitool avec `sudo`.

## Mises à jour

Au lancement, Multitool demande à GitHub quelle est la dernière version publiée (service **gratuit**, sans compte ni clé) et la compare à la sienne. Si une version
plus récente existe, un bandeau propose de **mettre à jour maintenant** ou de repousser (« Plus tard », valable jusqu'à la prochaine ouverture). Rien n'est
téléchargé ni installé sans votre clic.

**Quand une mise à jour est proposée** : uniquement après la publication d'une version (étiquette `vX.Y.Z`). Le logiciel interroge la dernière *version GitHub* ;
les envois sur `main` ne créent pas de version (la compilation ne produit alors que des fichiers de test dans l'onglet Actions), et le dépôt APT n'est mis à jour
qu'à la fin de la compilation d'une étiquette `v*`. Tant qu'aucune nouvelle étiquette n'est créée, ni la mise à jour du logiciel ni `apt upgrade` ne voient de nouveauté.

**Mise à jour automatique** (Windows, et Linux quand le logiciel est lancé en AppImage) : un clic sur « Mettre à jour maintenant » télécharge le nouvel
installateur depuis la page *Releases* du dépôt, **vérifie son empreinte SHA-256** (publiée par GitHub : un fichier corrompu ou modifié est refusé et supprimé),
lance l'installation, ferme Multitool puis le relance à la fin. Sous Windows l'installateur s'exécute en mode « passif » (barre de progression, aucune
question). Si quelque chose échoue, un message l'explique, l'ancienne version reste en place et le bouton devient « Ouvrir la page de téléchargement ». Pour un
.deb, un .rpm ou macOS (pas de fichier .dmg publié), l'installation reste manuelle : le bouton « Télécharger la mise à jour » ouvre la page du navigateur.

**Première mise à jour automatique** : la fonction n'existe qu'à partir de la version 0.8.1. Une copie plus ancienne (0.8.0 et avant) se contente d'ouvrir la
page de téléchargement ; il faut installer la 0.8.1 à la main une fois, les suivantes se feront d'un clic. Sans internet, ou si GitHub ne répond pas, rien ne s'affiche : la
vérification ne gêne jamais le démarrage. Seules les versions **publiées** (onglet *Releases* du dépôt, étiquette `v…`) sont proposées, pas les versions de
travail ni les préversions. Le numéro de version actuelle est affiché dans la barre du haut. En [mode portable](#mode-portable-clé-usb-sans-installation), la mise à jour reste manuelle sous Windows.
