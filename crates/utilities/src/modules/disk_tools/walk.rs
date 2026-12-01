//! Parcours de dossiers : itératif, sans suivre les liens symboliques ni les jonctions Windows
//! (qui peuvent boucler, ex. « Application Data » dans un profil), avec un plafond de sécurité.

use std::fs::{self, Metadata};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Vrai pour un lien symbolique, une jonction ou tout « point d'analyse » Windows.
pub fn is_link(meta: &Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const REPARSE_POINT: u32 = 0x400;
        if meta.file_attributes() & REPARSE_POINT != 0 {
            return true;
        }
    }
    false
}

#[derive(Debug, Default, Clone, Copy)]
pub struct WalkStats {
    pub files: u64,
    pub folders: u64,
    /// Éléments illisibles (droits, fichiers disparus).
    pub unreadable: u64,
    /// Parcours arrêté par un plafond (nombre d'éléments ou durée).
    pub truncated: bool,
}

pub struct Limits {
    pub max_entries: u64,
    pub max_time: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_entries: 3_000_000,
            max_time: Duration::from_secs(120),
        }
    }
}

/// Parcourt `root` : `on_file(chemin, taille, métadonnées)` pour chaque fichier, `on_tick(stats)`
/// régulièrement. Les liens ne sont ni suivis ni comptés.
pub fn walk_files(
    root: &Path,
    limits: &Limits,
    mut on_file: impl FnMut(&Path, u64, &Metadata),
    mut on_tick: impl FnMut(&WalkStats),
) -> WalkStats {
    let start = Instant::now();
    let mut stats = WalkStats::default();
    let mut stack: Vec<PathBuf> = vec![root.to_path_buf()];
    let mut last_tick = Instant::now();
    while let Some(dir) = stack.pop() {
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(_) => {
                stats.unreadable += 1;
                continue;
            }
        };
        stats.folders += 1;
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                stats.unreadable += 1;
                continue;
            };
            if is_link(&meta) {
                continue;
            }
            if meta.is_dir() {
                stack.push(path);
            } else if meta.is_file() {
                stats.files += 1;
                on_file(&path, meta.len(), &meta);
            }
            if stats.files + stats.folders > limits.max_entries || start.elapsed() > limits.max_time {
                stats.truncated = true;
                return stats;
            }
        }
        if last_tick.elapsed() > Duration::from_millis(150) {
            on_tick(&stats);
            last_tick = Instant::now();
        }
    }
    stats
}

/// Dossier personnel de l'utilisateur.
pub fn home_dir() -> Option<PathBuf> {
    std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .filter(|home| !home.is_empty())
        .map(PathBuf::from)
}

/// Sépare un chemin en (nom, dossier parent) pour l'affichage.
pub fn split_for_display(path: &Path) -> (String, String) {
    let name = path
        .file_name()
        .map_or_else(|| path.display().to_string(), |n| n.to_string_lossy().into_owned());
    let parent = path.parent().map(|p| p.display().to_string()).unwrap_or_default();
    (name, parent)
}

#[cfg(test)]
pub mod testing {
    use std::fs;
    use std::path::{Path, PathBuf};

    /// Dossier de travail vierge pour un test.
    pub fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("mt-disk-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    pub fn put(path: &Path, content: &[u8]) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, content).unwrap();
    }
}
