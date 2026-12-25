//! Outils disque : vérificateur d'empreintes, analyseur d'espace, nettoyeur de fichiers temporaires,
//! détecteur de doublons, comparateur de dossiers, renommage en masse, rangement de dossier, effaceur sécurisé.
//!
//! - `walk.rs` : parcours de dossiers sûr (ne suit jamais les liens ni les jonctions) ;
//! - `image_hash.rs` : empreinte visuelle des images (mode « images semblables » du détecteur de doublons) ;
//! - `file_hash.rs`, `disk_usage.rs`, `temp_cleaner.rs`, `duplicates.rs` : les utilitaires.

mod bulk_rename;
mod disk_usage;
mod duplicates;
mod file_hash;
mod folder_compare;
mod folder_tidy;
mod image_hash;
mod secure_eraser;
mod temp_cleaner;
pub(crate) mod walk;

use multitool_core::Registry;

pub fn register(registry: &mut Registry) {
    registry.register(Box::new(file_hash::FileHash));
    registry.register(Box::new(disk_usage::DiskUsage));
    registry.register(Box::new(temp_cleaner::TempCleaner::real()));
    registry.register(Box::new(duplicates::Duplicates));
    registry.register(Box::new(folder_compare::FolderCompare));
    registry.register(Box::new(bulk_rename::BulkRename));
    registry.register(Box::new(folder_tidy::FolderTidy));
    registry.register(Box::new(secure_eraser::SecureEraser));
}
