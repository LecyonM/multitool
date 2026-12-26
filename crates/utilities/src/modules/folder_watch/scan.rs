//! Relevé d'un dossier : liste des fichiers avec leur taille, leur date de modification et (méthode « contenu ») leur empreinte
//! SHA-256. Les liens et jonctions ne sont pas suivis ; les noms ignorés ne sont même pas parcourus.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, UNIX_EPOCH};

use crate::modules::disk_tools::walk::is_link;
use crate::util::hex;
use multitool_core::i18n::tr;
use multitool_core::tf;
use multitool_core::ProgressUpdate;
use sha2::{Digest, Sha256};

/// Nombre maximal de fichiers suivis : au-delà, un relevé incomplet ferait croire à des suppressions.
pub const MAX_FILES: usize = 200_000;
#[cfg(test)]
thread_local! {
    /// Plafond abaissé par les essais (chaque essai a son propre fil).
    pub static TEST_LIMIT: std::cell::Cell<usize> = const { std::cell::Cell::new(MAX_FILES) };
}

/// Plafond de fichiers en vigueur.
fn max_files() -> usize {
    #[cfg(test)]
    {
        TEST_LIMIT.with(std::cell::Cell::get)
    }
    #[cfg(not(test))]
    {
        MAX_FILES
    }
}

/// Durée maximale du parcours (hors calcul des empreintes).
const MAX_WALK: Duration = Duration::from_secs(300);

/// Comment on reconnaît qu'un fichier a changé.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    /// Empreinte SHA-256 du contenu : voit tout changement, plus lent.
    Content,
    /// Taille et date de modification : très rapide, mais ne voit pas un fichier modifié dont la date a été remise.
    Quick,
}

impl Method {
    pub fn from_id(id: &str) -> Option<Self> {
        match id {
            "content" | "" => Some(Self::Content),
            "quick" => Some(Self::Quick),
            _ => None,
        }
    }

    pub fn id(self) -> &'static str {
        match self {
            Self::Content => "content",
            Self::Quick => "quick",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Content => tr("contenu (SHA-256)", "content (SHA-256)"),
            Self::Quick => tr("taille et date", "size and date"),
        }
    }
}

/// Ce que l'on retient d'un fichier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileState {
    pub size: u64,
    /// Date de modification, en secondes depuis le 1er janvier 1970.
    pub mtime: i64,
    /// Empreinte SHA-256 en hexadécimal (méthode « contenu » seulement).
    pub hash: Option<String>,
}

/// Réglages d'un relevé.
#[derive(Debug, Clone)]
pub struct Options {
    pub method: Method,
    /// Inclure les fichiers et dossiers dont le nom commence par un point.
    pub hidden: bool,
    /// Noms ignorés (voir [`parse_exclude`]).
    pub exclude: Vec<String>,
}

/// Résultat d'un relevé.
#[derive(Debug, Default)]
pub struct Scan {
    /// Chemin relatif (séparé par des « / ») → état.
    pub files: BTreeMap<String, FileState>,
    /// Fichiers trouvés mais impossibles à lire (droits, fichier verrouillé).
    pub unreadable: BTreeSet<String>,
    /// Dossiers impossibles à ouvrir.
    pub unreadable_dirs: u64,
    /// Éléments laissés de côté (cachés ou ignorés).
    pub skipped: u64,
    /// Plafond atteint : le relevé est incomplet et ne doit pas servir à comparer.
    pub truncated: bool,
}

impl Scan {
    pub fn total_size(&self) -> u64 {
        self.files.values().map(|f| f.size).sum()
    }
}

/// Noms à ignorer, séparés par des virgules, des points-virgules ou des retours à la ligne : un nom exact (dossier ou fichier,
/// sans tenir compte de la casse) ou « *.ext » pour toute fin de nom.
pub fn parse_exclude(text: &str) -> Vec<String> {
    text.split([',', ';', '\n']).map(|part| part.trim().trim_end_matches(['/', '\\']).trim().to_lowercase()).filter(|part| !part.is_empty()).collect()
}

fn is_excluded(name: &str, patterns: &[String]) -> bool {
    let name = name.to_lowercase();
    patterns.iter().any(|pattern| match pattern.strip_prefix('*') {
        Some(suffix) => name.ends_with(suffix),
        None => &name == pattern,
    })
}

/// Date de modification en secondes depuis 1970 (négatif avant) ; 0 si le système ne la donne pas.
pub fn mtime_secs(meta: &fs::Metadata) -> i64 {
    match meta.modified() {
        Ok(time) => match time.duration_since(UNIX_EPOCH) {
            Ok(after) => i64::try_from(after.as_secs()).unwrap_or(i64::MAX),
            Err(before) => -i64::try_from(before.duration().as_secs()).unwrap_or(i64::MAX),
        },
        Err(_) => 0,
    }
}

/// Parcourt `root` et relève chaque fichier. `skip` désigne un fichier à ne jamais compter (le fichier de référence, s'il est dans
/// le dossier). Avec la méthode « contenu », calcule aussi l'empreinte de chaque fichier, avec un avancement par octets.
pub fn scan(root: &Path, options: &Options, skip: Option<&Path>, progress: &dyn Fn(ProgressUpdate)) -> Scan {
    let mut found = Scan::default();
    walk(root, options, skip, &mut found, progress);
    if options.method == Method::Content && !found.truncated {
        hash_all(root, &mut found, progress);
    }
    found
}

fn walk(root: &Path, options: &Options, skip: Option<&Path>, found: &mut Scan, progress: &dyn Fn(ProgressUpdate)) {
    let started = Instant::now();
    let mut last = Instant::now() - Duration::from_secs(1);
    let mut stack: Vec<(PathBuf, String)> = vec![(root.to_path_buf(), String::new())];
    while let Some((dir, prefix)) = stack.pop() {
        let Ok(read) = fs::read_dir(&dir) else {
            found.unreadable_dirs += 1;
            continue;
        };
        for entry in read.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if (!options.hidden && name.starts_with('.')) || is_excluded(&name, &options.exclude) {
                found.skipped += 1;
                continue;
            }
            let path = entry.path();
            if skip.is_some_and(|s| s == path) {
                continue;
            }
            let Ok(meta) = fs::symlink_metadata(&path) else {
                found.unreadable.insert(format!("{prefix}{name}"));
                continue;
            };
            if is_link(&meta) {
                found.skipped += 1;
            } else if meta.is_dir() {
                stack.push((path, format!("{prefix}{name}/")));
            } else if meta.is_file() {
                found.files.insert(format!("{prefix}{name}"), FileState { size: meta.len(), mtime: mtime_secs(&meta), hash: None });
            }
            if found.files.len() >= max_files() || started.elapsed() > MAX_WALK {
                found.truncated = true;
                return;
            }
        }
        if last.elapsed() > Duration::from_millis(150) {
            progress(ProgressUpdate::indeterminate(tf!("Lecture du dossier : {} fichiers…", "Reading the folder: {} files…", found.files.len())));
            last = Instant::now();
        }
    }
}

/// SHA-256 d'un fichier ; `add` reçoit le nombre d'octets lus au fil de l'eau.
pub fn hash_file(path: &Path, add: &mut dyn FnMut(u64)) -> std::io::Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 256 * 1024];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
        add(read as u64);
    }
    Ok(hex(&hasher.finalize()))
}

fn hash_all(root: &Path, found: &mut Scan, progress: &dyn Fn(ProgressUpdate)) {
    let total = found.total_size();
    let count = found.files.len();
    let (mut done, mut last) = (0u64, Instant::now() - Duration::from_secs(1));
    let names: Vec<String> = found.files.keys().cloned().collect();
    for (position, name) in names.iter().enumerate() {
        let path = root.join(name);
        let mut report = |bytes: u64| {
            done += bytes;
            if last.elapsed() > Duration::from_millis(120) {
                let fraction = if total == 0 { 1.0 } else { (done as f64 / total as f64).min(1.0) };
                progress(ProgressUpdate::new(fraction, tf!("Empreintes : fichier {} sur {}", "Fingerprints: file {} of {}", position + 1, count)));
                last = Instant::now();
            }
        };
        match hash_file(&path, &mut report) {
            Ok(hash) => {
                if let Some(state) = found.files.get_mut(name) {
                    state.hash = Some(hash);
                }
            }
            Err(_) => {
                // Un fichier qui n'a pas pu être lu (droits, verrou, disparu) n'est ni « inchangé » ni « supprimé » : on le signale.
                found.files.remove(name);
                found.unreadable.insert(name.clone());
            }
        }
    }
}
