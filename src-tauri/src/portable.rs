//! Mode portable : toutes les données de l'application (réglages, historique, favoris, mémoire de traduction…) restent dans un
//! dossier **à côté du programme** au lieu du profil de l'utilisateur. On copie le dossier sur une clé USB et tout suit.
//!
//! Le mode s'active quand un fichier `portable.txt` se trouve à côté du programme (à côté du fichier `.AppImage` sous Linux,
//! car le programme lui-même est alors monté ailleurs). Les données vont dans `Multitool-data/` : `webview/` pour ce que garde
//! la fenêtre (localStorage), le reste pour les fichiers écrits par les outils. La variable `MULTITOOL_DATA_DIR` donne ce
//! dossier aux outils.

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use multitool_core::tf;

/// Fichier à placer à côté du programme pour activer le mode portable.
pub const MARKER: &str = "portable.txt";
/// Dossier des données, créé à côté du programme.
pub const DATA_FOLDER: &str = "Multitool-data";
const WEBVIEW_FOLDER: &str = "webview";

static ACTIVE: OnceLock<Option<PathBuf>> = OnceLock::new();

/// Dossier qui contient le programme : celui du fichier `.AppImage` quand on en lance un, sinon celui de l'exécutable.
fn program_dir() -> Option<PathBuf> {
    if let Some(appimage) = std::env::var_os("APPIMAGE").filter(|v| !v.is_empty()) {
        return Path::new(&appimage).parent().map(Path::to_path_buf);
    }
    std::env::current_exe()
        .ok()?
        .parent()
        .map(Path::to_path_buf)
}

/// Le dossier des données si `dir` porte le fichier `portable.txt`.
pub fn data_dir_for(dir: &Path) -> Option<PathBuf> {
    dir.join(MARKER).is_file().then(|| dir.join(DATA_FOLDER))
}

/// À appeler une seule fois, au tout début de `main` (avant de lancer des tâches : elle écrit une variable d'environnement).
/// Si le dossier de données ne peut pas être créé (clé protégée en écriture…), l'application reste en mode normal.
pub fn activate() {
    ACTIVE.get_or_init(|| {
        let dir = data_dir_for(&program_dir()?)?;
        match std::fs::create_dir_all(dir.join(WEBVIEW_FOLDER)) {
            Ok(()) => {
                std::env::set_var("MULTITOOL_DATA_DIR", &dir);
                Some(dir)
            }
            Err(error) => {
                eprintln!("{}", tf!("Mode portable impossible ({error}) : les données restent dans le dossier habituel.", "Portable mode unavailable ({error}): data stays in the usual folder."));
                None
            }
        }
    });
}

/// Dossier des données du mode portable, s'il est actif.
pub fn data_dir() -> Option<&'static Path> {
    ACTIVE.get().and_then(|dir| dir.as_deref())
}

/// Dossier que la fenêtre (WebView) utilise pour ses données, en mode portable seulement.
pub fn webview_dir() -> Option<PathBuf> {
    data_dir().map(|dir| dir.join(WEBVIEW_FOLDER))
}

pub fn is_active() -> bool {
    data_dir().is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("multitool-portable-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn the_marker_file_next_to_the_program_switches_the_mode_on() {
        let dir = temp("marker");
        assert_eq!(data_dir_for(&dir), None, "sans fichier, mode normal");
        std::fs::write(dir.join(MARKER), "").unwrap();
        assert_eq!(data_dir_for(&dir), Some(dir.join(DATA_FOLDER)));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_folder_named_like_the_marker_does_not_count() {
        let dir = temp("folder");
        std::fs::create_dir(dir.join(MARKER)).unwrap();
        assert_eq!(data_dir_for(&dir), None);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_missing_program_folder_is_normal_mode() {
        assert_eq!(data_dir_for(Path::new("/dossier/qui/n/existe/pas")), None);
    }
}
