//! Utilitaires « en direct » : au lieu d'un résultat unique, une **session** reste ouverte et produit
//! des lignes en continu (ex. capture de paquets). L'interface vient les chercher à intervalles
//! réguliers avec [`LiveSession::poll`], sans jamais bloquer.

use serde::Serialize;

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
}

/// Un format d'export proposé par la session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LiveExport {
    /// Valeur transmise à [`LiveSession::export`].
    pub format: String,
    /// Texte du bouton et de la boîte « Enregistrer sous ».
    pub label: String,
    pub extension: String,
}

impl LiveExport {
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
            empty: "En attente de données…".into(),
        }
    }
}

/// Détail d'une ligne : explication en clair, couches décodées, contenu brut.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct LiveDetail {
    pub title: String,
    /// Phrase en français qui dit ce que fait ce paquet.
    pub explain: String,
    pub sections: Vec<LiveSection>,
    /// Vue hexadécimale prête à afficher (une ligne de texte par 16 octets).
    pub hex: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct LiveSection {
    pub title: String,
    pub rows: Vec<(String, String)>,
}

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
