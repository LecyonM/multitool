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
