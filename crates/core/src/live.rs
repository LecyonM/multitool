//! Utilitaires « en direct » : au lieu d'un résultat unique, une **session** reste ouverte et produit
//! des lignes en continu (ex. capture de paquets). L'interface vient les chercher à intervalles
//! réguliers avec [`LiveSession::poll`], sans jamais bloquer.

use serde::{Deserialize, Serialize};

use crate::i18n::tr;
use crate::Output;

/// Nouvelles lignes depuis le curseur donné.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct LivePoll {
    /// Une ligne = une liste de cellules ; la première est l'identifiant de la ligne.
    pub rows: Vec<Vec<String>>,
    /// À renvoyer au prochain appel pour ne recevoir que la suite.
    pub cursor: u64,
    /// `false` une fois la session arrêtée (les données restent consultables).
    pub running: bool,
    /// Ligne d'état affichée sous la barre d'outils (compteurs, pertes…).
    pub status: String,
    /// Nombre total de lignes conservées (avant filtre).
    pub total: u64,
    /// `true` : `rows` contient le tableau complet, qui remplace l'affichage (tableaux qui changent
    /// sur place, comme des statistiques par machine). `false` : seulement les lignes nouvelles.
    pub snapshot: bool,
    /// Alertes survenues depuis le curseur donné (l'interface les annonce et, fenêtre au second plan, les
    /// signale au système). Vide pour les sessions sans alertes.
    pub alerts: Vec<String>,
}

/// Mots propres à un outil en direct : une capture se ferme, un ping se démarre, un récepteur écoute…
/// Connus avant le démarrage (voir `UtilityInfo::live`), car le premier bouton en dépend.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveWords {
    /// Bouton qui lance la session (ex. « Démarrer la capture »).
    pub start: String,
    /// Bouton qui la ferme et rend la place aux réglages (ex. « Fermer la capture »).
    pub close: String,
    /// Titre de l'encadré pendant la session (ex. « Capture en direct »).
    pub title: String,
    /// Nom du tableau, lu par les lecteurs d'écran (ex. « Paquets capturés »).
    pub table: String,
    /// Annonce après « Arrêter ».
    pub stopped: String,
    /// Annonce après la fermeture.
    pub closed: String,
    /// Message quand la ligne choisie n'est plus en mémoire.
    pub gone: String,
    /// Début du nom des fichiers exportés, sans accent ni espace (ex. `capture`).
    pub file: String,
}

impl LiveWords {
    /// Construit les mots d'un outil, dans l'ordre des champs.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        start: &str,
        close: &str,
        title: &str,
        table: &str,
        stopped: &str,
        closed: &str,
        gone: &str,
        file: &str,
    ) -> Self {
        LiveWords {
            start: start.into(),
            close: close.into(),
            title: title.into(),
            table: table.into(),
            stopped: stopped.into(),
            closed: closed.into(),
            gone: gone.into(),
            file: file.into(),
        }
    }
}

/// Un format d'export proposé par la session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LiveExport {
    /// Valeur transmise à [`LiveSession::export`].
    pub format: String,
    /// Texte du bouton et de la boîte « Enregistrer sous ».
    pub label: String,
    /// Extension du fichier proposée par défaut, sans point (ex. `pcap`, `csv`).
    pub extension: String,
}

impl LiveExport {
    /// Construit un format d'export à partir de textes statiques (identifiant, libellé, extension).
    pub fn new(format: &str, label: &str, extension: &str) -> Self {
        LiveExport {
            format: format.into(),
            label: label.into(),
            extension: extension.into(),
        }
    }
}

/// Ce que l'interface doit proposer autour du tableau.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LiveFeatures {
    /// Texte d'aide du champ de filtre ; `None` = pas de champ de filtre.
    pub filter_hint: Option<String>,
    /// Formats d'export proposés ; liste vide = pas de bouton d'export.
    pub exports: Vec<LiveExport>,
    /// Bouton « Synthèse ».
    pub summary: bool,
    /// Bouton « Vider ».
    pub clear: bool,
    /// Case « Suivre le direct » (défilement automatique vers les nouveautés).
    pub follow: bool,
    /// Une ligne peut être ouverte pour voir son détail.
    pub detail: bool,
    /// Texte affiché tant que le tableau est vide.
    pub empty: String,
    /// Ouvre tout de suite le détail de la première ligne (utile quand le détail porte la courbe, comme dans le
    /// moniteur de performances) ; un clic sur une autre ligne reprend la main.
    pub select_first: bool,
}

impl Default for LiveFeatures {
    fn default() -> Self {
        LiveFeatures {
            filter_hint: None,
            exports: Vec::new(),
            summary: false,
            clear: true,
            follow: true,
            detail: true,
            empty: tr("En attente de données…", "Waiting for data…").into(),
            select_first: false,
        }
    }
}

/// Détail d'une ligne : explication en clair, couches décodées, contenu brut.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct LiveDetail {
    /// Titre court de la ligne ouverte (ex. résumé du paquet).
    pub title: String,
    /// Phrase en français qui dit ce que fait ce paquet.
    pub explain: String,
    /// Couches ou groupes de champs décodés, affichés dans l'ordre.
    pub sections: Vec<LiveSection>,
    /// Vue hexadécimale prête à afficher (une ligne de texte par 16 octets).
    pub hex: String,
    /// Courbe à dessiner au-dessus des sections (ex. latence d'une cible), si la session en propose une.
    pub chart: Option<LiveChart>,
}

/// Courbe d'une grandeur mesurée dans le temps : une valeur par mesure, `None` pour une mesure perdue.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct LiveChart {
    /// Titre au-dessus de la courbe.
    pub title: String,
    /// Unité des valeurs, affichée sur l'axe (ex. `ms`).
    pub unit: String,
    /// Valeurs de la plus ancienne à la plus récente.
    pub points: Vec<Option<f64>>,
    /// Ligne horizontale de référence (ex. seuil d'alerte), si elle existe.
    pub threshold: Option<f64>,
    /// Sommet fixe de l'axe vertical (ex. 100 pour un pourcentage) ; `None` = l'interface choisit un chiffre rond
    /// au-dessus de la plus grande valeur.
    pub ceiling: Option<f64>,
    /// Texte sous l'extrémité gauche de la courbe (ex. « il y a 10 min ») ; `None` = « il y a N mesures ».
    pub since: Option<String>,
    /// Phrase qui résume la courbe pour les lecteurs d'écran (le dessin n'est pas lu).
    pub summary: String,
}

/// Un bloc du détail d'une ligne (ex. une couche de protocole) : un titre et des paires nom/valeur.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct LiveSection {
    /// Nom du bloc (ex. « IPv4 »).
    pub title: String,
    /// Paires `(champ, valeur)` déjà mises en forme pour l'affichage.
    pub rows: Vec<(String, String)>,
}

/// Contrat d'une session en direct, pilotée par l'interface. `Send + Sync` : la production des lignes
/// tourne dans un autre fil pendant que l'interface appelle ces méthodes ; elles ne doivent donc pas bloquer.
pub trait LiveSession: Send + Sync {
    /// Boutons et champs à afficher (par défaut : un simple tableau avec « Arrêter » et « Vider »).
    fn features(&self) -> LiveFeatures {
        LiveFeatures::default()
    }
    /// En-têtes des colonnes (sans l'identifiant).
    fn columns(&self) -> Vec<String>;
    /// Lignes nouvelles depuis `cursor` qui passent le filtre d'affichage (au plus quelques milliers).
    /// Un filtre invalide renvoie un message d'erreur lisible.
    fn poll(&self, cursor: u64, filter: &str) -> Result<LivePoll, String>;
    /// Détail de la ligne dont l'identifiant (première cellule) est `id` ; `None` si elle n'est plus conservée.
    fn detail(&self, id: u64) -> Option<LiveDetail>;
    /// Tableau de synthèse (statistiques, conversations, noms vus…), réutilise l'afficheur de résultats.
    fn summary(&self, filter: &str) -> Output;
    /// Enregistre les lignes (qui passent le filtre) dans un fichier ; `format` est propre à l'utilitaire.
    /// Renvoie le chemin réellement écrit.
    fn export(&self, format: &str, filter: &str, path: &str) -> Result<String, String>;
    /// Vide les données conservées.
    fn clear(&self);
    /// Arrête la production de nouvelles lignes ; l'existant reste consultable.
    fn stop(&self);
}
