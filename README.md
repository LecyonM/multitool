<p align="center">
  <img src="ui/img/logo.svg" alt="Logo de Multitool" width="96">
</p>

<h1 align="center">Multitool</h1>

<p align="center">
  Soixante-trois utilitaires du quotidien dans une seule application de bureau :<br>
  réseau, internet, sécurité, système, fichiers et texte.
</p>

<p align="center">
  <a href="https://github.com/LecyonM/multitool/actions/workflows/build.yml"><img src="https://github.com/LecyonM/multitool/actions/workflows/build.yml/badge.svg" alt="État de la compilation"></a>
  <img src="https://img.shields.io/badge/plateformes-Windows%20%7C%20Linux%20%7C%20macOS-4c6ef5" alt="Plateformes : Windows, Linux, macOS">
  <img src="https://img.shields.io/badge/Rust-Tauri%202-dea584" alt="Rust et Tauri 2">
</p>

<p align="center">
  <a href="#installation">Installation</a> ·
  <a href="#les-outils">Outils</a> ·
  <a href="docs/utilisation.md">Utilisation</a> ·
  <a href="docs/developpement.md">Développement</a> ·
  <a href="CHANGELOG.md">Journal des modifications</a>
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/img/apercu-sombre.png">
    <img src="docs/img/apercu-clair.png" alt="Multitool, style par défaut, clair ou sombre selon le thème de GitHub" width="49%">
  </picture>
  <img src="docs/img/apercu-contraste.png" alt="Multitool, mode contraste élevé" width="49%">
</p>

## Fonctionnalités

- **Soixante-trois outils** (soixante-quatre sous Windows, avec le désinstalleur) regroupés par famille, avec recherche rapide (`Ctrl+K`), une aide illustrée (« ? ») sur chaque page, et un **tableau de bord** d'accueil (état de la machine en direct, alertes, derniers résultats).
- **Capture réseau en direct**, façon Wireshark, avec explication de chaque paquet en langage clair (qui parle à qui, pour faire quoi).
- **Mise à jour en un clic** : au lancement, le logiciel compare sa version à la dernière publiée sur GitHub ; « Mettre à jour maintenant » télécharge l'installateur, vérifie son intégrité, l'installe et relance le logiciel (gratuit, rien ne se fait sans votre clic).
- **Interface accessible** : 18 styles au choix en clair et en sombre, mode contraste élevé, navigation complète au clavier.
- **Français ou anglais** : un sélecteur de langue dans les réglages (interface, outils et fiches d'aide traduits ; seules les captures de l'aide restent en français, voir le [journal des modifications](CHANGELOG.md)).
- **Surveillances en arrière-plan** : Multitool relance un outil à intervalle régulier (nouvel appareil sur le réseau, port qui s'ouvre, certificat qui expire, serveur qui ne répond plus…) et prévient par une notification, même fenêtre fermée si l'option « zone de notification » est cochée. Le même écran peut aussi **vider les fichiers temporaires à intervalle régulier** (nettoyage planifié, désactivé par défaut).
- **Résultats exploitables** : copie en un clic, export en PDF, CSV ou JSON, historique des dernières exécutions de chaque outil (en clair, chiffré par mot de passe ou désactivé).
- **Suppressions encadrées** : les outils qui suppriment (fichiers temporaires, doublons, restes d'un programme) demandent une confirmation et préviennent quand la corbeille n'est pas utilisée.
- **Extensible** : un nouvel outil se crée en déposant un seul fichier Rust (plus sa fiche d'aide), l'interface se construit toute seule.

## Les outils

| Famille | Outils |
|---|---|
| **Réseau** | Rapport complet de diagnostic · Diagnostic réseau en un clic · Scanner de réseau · Scanner de ports · Informations sur ma connexion · Analyseur Wi-Fi · Test DNS · Test de latence et de débit · Traceroute · Test de l'heure (NTP) · Wake-on-LAN · Capture de paquets en direct · Bande passante par application · Calculateur de sous-réseaux · Fabricant d'une adresse MAC · Requêtes DNS détaillées · Ports en écoute · Port ouvert depuis Internet · Voisins réseau (table ARP) · Boîte à outils d'encodage · Détecteur de serveurs DHCP · Ping continu et route (MTR) · Récepteur syslog · Éditeur du fichier hosts · Testeur de messagerie · Client SNMP · Découverte d'appareils (mDNS / UPnP) |
| **Internet** | Téléchargeur de vidéo (file d'attente, reprise) · En-têtes HTTP et sécurité · Whois / RDAP · Géolocalisation d'une adresse IP · Test de fuite DNS et IP |
| **Sécurité** | Mot de passe compromis · Audit de sécurité (étendu : persistance, durcissement, comptes et secrets, réseau) · Vérificateur de fichiers · Certificat TLS d'un serveur · Analyseur de liens et de courriels |
| **Système** | Fiche de la machine · Moniteur de processus · Moniteur de performances · Gestionnaire de démarrage · Désinstalleur de programmes · Journaux d'événements · Tâches planifiées |
| **Fichiers** | Vérificateur d'intégrité de fichier · Analyseur d'espace disque · Nettoyeur de fichiers temporaires · Détecteur de doublons · Comparateur de dossiers · Renommage en masse · Rangement de dossier · Effaceur sécurisé de fichiers · Archives zip · Surveillance d'un dossier · Métadonnées des fichiers · Images en lot |
| **Texte** | Traducteur (plus de 60 langues, textes, fichiers et sous-titres) · Testeur d'expressions régulières · Comparateur de textes · Générateur de QR codes · Lecteur de QR codes · Convertisseur de formats (JSON, YAML, CSV, XML) · Analyseur de journaux (accès web, SSH) · Outils de certificats (lecture, auto-signé, CSR) |

La capture de paquets demande Npcap (Windows) ou libpcap et des droits sur la carte réseau (voir [Installation](docs/installation.md#capture-de-paquets-npcap-libpcap-et-droits)). Quelques outils dépendent du système : le désinstalleur est réservé à Windows, le gestionnaire de démarrage et l'audit de sécurité à Windows et Linux
(sous macOS, l'audit ne contrôle que les ports). Le détail, les limites et ce qui a été vérifié sont dans la [documentation des outils](docs/outils.md).

## Installation

| Système | Fichier | À savoir |
|---|---|---|
| **Windows** | `Multitool_<version>_x64-setup.exe` | Sans droits administrateur. SmartScreen peut demander une confirmation (installateur non signé, [sommes de contrôle](docs/installation.md#vérifier-un-téléchargement-installateurs-non-signés) fournies). |
| **Linux** | `.deb`, `.rpm`, `.AppImage` ou **`sudo apt install multitool`** ([une commande](docs/installation.md#une-seule-commande-ubuntu-debian-linux-mint)) | Ubuntu 22.04, Debian 12 ou Fedora 36 et plus récents. |
| **macOS** | `Multitool_<version>_universal.dmg` | Intel et Apple Silicon. Première ouverture à autoriser à la main (application non notarisée). |

Les installateurs se téléchargent sur GitHub, page [**Releases**](https://github.com/LecyonM/multitool/releases). Entre deux versions publiées, ceux de la dernière compilation sont dans l'onglet **Actions**, rubrique **Artifacts** (compte GitHub nécessaire).
**Sans installation** : `Multitool_<version>_x64-portable.zip` (Windows) se décompresse n'importe où, par exemple sur une clé USB ; toutes les données restent à côté du programme ([mode portable](docs/installation.md#mode-portable-clé-usb-sans-installation)).
La procédure complète pour chaque système est dans le [guide d'installation](docs/installation.md).

## Compiler depuis les sources

Prérequis : [Rust](https://rustup.rs) (stable) et [Node.js](https://nodejs.org) 20 ou plus, plus les dépendances système de votre plateforme
(détaillées dans le [guide du développeur](docs/developpement.md#compiler-et-lancer)).

```bash
npm install     # une seule fois
npm run dev     # lance l'application en mode développement
npm run build   # produit l'exécutable et les installateurs de la plateforme courante
cargo test      # tests du noyau et des utilitaires
```

## Documentation

| Page | Contenu |
|---|---|
| [Installation](docs/installation.md) | Télécharger et installer sur Windows, Linux et macOS |
| [Utilisation](docs/utilisation.md) | Interface, styles, contraste élevé, historique, surveillances, exports, ligne de commande |
| [Outils](docs/outils.md) | Description détaillée de chaque outil, limites et vérifications |
| [Guide du développeur](docs/developpement.md) | Architecture, ajout d'un outil, compilation, CI, tests, logo |
| [Feuille de route](docs/idees.md) | Idées validées, numérotées, avec leur état d'avancement |
| [Journal des modifications](CHANGELOG.md) | Historique daté de chaque changement |

## Licence

Multitool est publié sous [licence MIT](LICENSE).

## Contribuer

Ajouter un outil revient à créer un fichier dans `crates/utilities/src/modules/` et sa fiche d'aide dans `ui/help/` (français, anglais et capture) : aucun fichier existant à modifier. Avant de proposer un changement,
lancer `cargo test`, `cargo fmt --all --check` et `cargo clippy --workspace --all-targets`. Les conventions sont dans le
[guide du développeur](docs/developpement.md#ajouter-un-utilitaire).
