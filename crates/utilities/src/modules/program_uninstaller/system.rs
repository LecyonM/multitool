//! Ce dont le désinstalleur a besoin du système : registre, dossiers à fouiller, lancement du
//! désinstalleur d'un programme. Tout passe par ces deux interfaces, ce qui permet de tester toute
//! la logique (recherche, protections, suppression) avec un faux système, sur n'importe quel OS.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Lecture et suppression dans le registre. Les chemins ont la forme `HKLM\SOFTWARE\Éditeur\Produit`.
pub trait RegistryApi: Send + Sync {
    /// Noms des sous-clés directes de `path` (vide si la clé n'existe pas).
    fn subkeys(&self, path: &str) -> Vec<String>;
    /// Valeurs texte ou numériques de la clé, converties en texte.
    fn values(&self, path: &str) -> BTreeMap<String, String>;
    /// Vrai si la clé existe.
    fn exists(&self, path: &str) -> bool;
    /// Supprime la clé et tout ce qu'elle contient.
    fn delete_tree(&self, path: &str) -> Result<(), String>;
    /// Écrit une copie de la clé (fichier `.reg` sous Windows) pour pouvoir la restaurer.
    fn export(&self, path: &str, file: &Path) -> Result<(), String>;
}

/// Accès à la machine : registre, dossiers à fouiller, sauvegardes et lancement du désinstalleur.
/// Implémentée par le vrai Windows ou par un faux système pour les tests.
pub trait System: Send + Sync {
    /// Le registre de ce système.
    fn registry(&self) -> &dyn RegistryApi;
    /// Dossiers dont on examine les éléments directs (Program Files, AppData, menu Démarrer…).
    fn file_roots(&self) -> Vec<PathBuf>;
    /// Où ranger les sauvegardes du registre.
    fn backup_dir(&self) -> PathBuf;
    /// Lance le désinstalleur du programme et attend sa fin. Renvoie une phrase de compte rendu.
    fn run_uninstaller(&self, uninstall_command: &str) -> Result<String, String>;
    /// Lancements relevés par le système (Windows : UserAssist) ; vide quand il n'en garde pas.
    fn last_launches(&self) -> Vec<super::usage::Launch>;
    /// Crée un point de restauration du système avant une désinstallation. `Err` avec une raison lisible si c'est
    /// impossible (droits, protection du système désactivée) : l'appelant ne désinstalle alors pas.
    fn create_restore_point(&self, description: &str) -> Result<String, String>;
}

/// Racines du registre où Windows range la liste des programmes installés.
pub const UNINSTALL_ROOTS: [&str; 3] = [
    r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
    r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
    r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
];

/// Racines du registre où les programmes rangent leurs réglages.
pub const SOFTWARE_ROOTS: [&str; 3] = [r"HKCU\SOFTWARE", r"HKLM\SOFTWARE", r"HKLM\SOFTWARE\WOW6432Node"];

/// Le vrai système, ou le faux système d'essai, ou rien (autres plateformes : l'utilitaire est masqué).
pub fn current() -> Option<Box<dyn System>> {
    #[cfg(feature = "uninstaller-fixture")]
    if let Some(dir) = std::env::var_os("MULTITOOL_UNINSTALLER_FIXTURE") {
        return Some(Box::new(fake::FakeSystem::open(PathBuf::from(dir))));
    }
    #[cfg(windows)]
    {
        Some(Box::new(windows::WindowsSystem))
    }
    #[cfg(not(windows))]
    {
        None
    }
}

#[cfg(windows)]
mod windows;

#[cfg(any(test, feature = "uninstaller-fixture"))]
pub mod fake;
