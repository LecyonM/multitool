//! Création d'une archive zip à partir des éléments d'un dossier : parcours sans suivre les liens, fichiers cachés en option,
//! écriture dans un fichier provisoire renommé à la fin, jamais d'écrasement d'une archive existante.

use std::fs::{self, File, Metadata};
use std::io::{BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

use crate::modules::disk_tools::walk::is_link;
use multitool_core::i18n::tr;
use multitool_core::tf;
use multitool_core::ProgressUpdate;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, DateTime, ZipWriter};

/// Nombre maximal de fichiers dans une archive créée.
pub const MAX_FILES: usize = 500_000;
/// Durée maximale du parcours d'un dossier.
const MAX_WALK: Duration = Duration::from_secs(300);
/// Au-delà de cette taille, un fichier est écrit au format « zip64 ».
const ZIP64_FROM: u64 = 3 * 1024 * 1024 * 1024;

/// Niveau de compression.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    Store,
    Fast,
    Normal,
    Best,
}

impl Level {
    pub fn from_id(id: &str) -> Option<Self> {
        Some(match id {
            "store" => Self::Store,
            "fast" => Self::Fast,
            "normal" | "" => Self::Normal,
            "best" => Self::Best,
            _ => return None,
        })
    }
}

/// Un fichier à ranger dans l'archive.
#[derive(Debug, Clone)]
pub struct FileEntry {
    pub path: PathBuf,
    /// Nom dans l'archive, avec des « / ».
    pub name: String,
    pub size: u64,
    pub mode: u32,
    pub modified: Option<SystemTime>,
}

/// Ce que le parcours a trouvé.
#[derive(Debug, Default)]
pub struct Gathered {
    pub files: Vec<FileEntry>,
    /// Noms (terminés par « / ») de tous les dossiers, y compris les vides, avec leur date.
    pub dirs: Vec<(String, Option<SystemTime>)>,
    pub links: usize,
    pub unreadable: usize,
    pub truncated: bool,
}

/// Vrai pour un nom caché (commençant par un point).
pub fn is_hidden(name: &str) -> bool {
    name.starts_with('.')
}

/// Droits d'accès Unix d'un fichier (0o644 là où ils n'existent pas).
fn mode_of(meta: &Metadata) -> u32 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        meta.mode() & 0o777
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        0o644
    }
}

/// Parcourt les éléments `items` (noms directement sous `root`) : fichiers et dossiers, sans suivre les liens. `skip` désigne un
/// fichier à ne jamais ranger (l'archive en cours d'écriture, si elle est dans le dossier).
pub fn gather(root: &Path, items: &[String], include_hidden: bool, skip: &[PathBuf]) -> Gathered {
    let started = Instant::now();
    let mut found = Gathered::default();
    let mut stack: Vec<(PathBuf, String)> = Vec::new();
    for item in items.iter().rev() {
        stack.push((root.join(item), item.clone()));
    }
    while let Some((path, name)) = stack.pop() {
        if found.files.len() >= MAX_FILES || started.elapsed() > MAX_WALK {
            found.truncated = true;
            break;
        }
        if skip.iter().any(|s| s == &path) {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            found.unreadable += 1;
            continue;
        };
        if is_link(&meta) {
            found.links += 1;
        } else if meta.is_file() {
            found.files.push(FileEntry { path, name, size: meta.len(), mode: mode_of(&meta), modified: meta.modified().ok() });
        } else if meta.is_dir() {
            found.dirs.push((format!("{name}/"), meta.modified().ok()));
            let Ok(read) = fs::read_dir(&path) else {
                found.unreadable += 1;
                continue;
            };
            let mut children: Vec<String> = read.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).filter(|n| include_hidden || !is_hidden(n)).collect();
            children.sort();
            for child in children.into_iter().rev() {
                stack.push((path.join(&child), format!("{name}/{child}")));
            }
        }
    }
    found
}

/// Date d'un fichier au format des archives zip (heure locale), si elle est représentable (1980 à 2107).
fn zip_time(time: SystemTime) -> Option<DateTime> {
    let zoned = jiff::Timestamp::try_from(time).ok()?.to_zoned(jiff::tz::TimeZone::system());
    DateTime::from_date_and_time(u16::try_from(zoned.year()).ok()?, zoned.month() as u8, zoned.day() as u8, zoned.hour() as u8, zoned.minute() as u8, zoned.second() as u8).ok()
}

/// Archive créée.
#[derive(Debug)]
pub struct Created {
    pub path: PathBuf,
    pub files: usize,
    pub dirs: usize,
    pub original: u64,
    pub packed: u64,
    /// Fichiers laissés de côté (nom, raison).
    pub skipped: Vec<(String, String)>,
    /// Liens (symboliques ou jonctions) non suivis et éléments illisibles.
    pub links: usize,
    pub unreadable: usize,
}

/// Nom de fichier utilisable : sans « .zip », sans séparateur ni caractère interdit.
pub fn clean_stem(wanted: &str, fallback: &str) -> String {
    let wanted = wanted.trim();
    let wanted = if wanted.len() >= 4 && wanted[wanted.len() - 4..].eq_ignore_ascii_case(".zip") { &wanted[..wanted.len() - 4] } else { wanted };
    let cleaned: String = wanted.chars().map(|c| if c.is_control() || matches!(c, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*') { '_' } else { c }).collect();
    let cleaned = cleaned.trim().trim_end_matches('.').trim().to_string();
    if cleaned.is_empty() {
        fallback.to_string()
    } else {
        cleaned
    }
}

/// `dest/stem.zip`, ou `dest/stem (2).zip`… : un nom libre, pour ne jamais écraser une archive.
pub fn free_path(dest: &Path, stem: &str) -> PathBuf {
    let first = dest.join(format!("{stem}.zip"));
    if fs::symlink_metadata(&first).is_err() {
        return first;
    }
    (2..10_000).map(|n| dest.join(format!("{stem} ({n}).zip"))).find(|p| fs::symlink_metadata(p).is_err()).unwrap_or(first)
}

fn options_for(level: Level) -> SimpleFileOptions {
    let base = SimpleFileOptions::default();
    match level {
        Level::Store => base.compression_method(CompressionMethod::Stored),
        Level::Fast => base.compression_method(CompressionMethod::Deflated).compression_level(Some(1)),
        Level::Normal => base.compression_method(CompressionMethod::Deflated).compression_level(Some(6)),
        Level::Best => base.compression_method(CompressionMethod::Deflated).compression_level(Some(9)),
    }
}

/// Crée `dest/<stem>.zip` avec les éléments `items` de `root`.
pub fn create(root: &Path, items: &[String], dest: &Path, stem: &str, level: Level, include_hidden: bool, progress: &dyn Fn(ProgressUpdate)) -> Result<Created, String> {
    let final_path = free_path(dest, stem);
    let part_path = PathBuf::from(format!("{}.part", final_path.display()));
    progress(ProgressUpdate::indeterminate(tr("Lecture du dossier…", "Reading the folder…")));
    let found = gather(root, items, include_hidden, &[final_path.clone(), part_path.clone()]);
    if found.truncated {
        return Err(tf!(
            "Trop d'éléments (plus de {MAX_FILES} fichiers) ou parcours trop long : décochez des dossiers ou choisissez un dossier plus petit.",
            "Too many items (over {MAX_FILES} files) or scan too long: untick some folders or choose a smaller folder."
        ));
    }
    if found.files.is_empty() && found.dirs.is_empty() {
        return Err(tr("Rien à ranger dans l'archive : les éléments cochés sont vides, cachés ou illisibles.", "Nothing to put in the archive: the ticked items are empty, hidden or unreadable.").into());
    }
    fs::create_dir_all(dest).map_err(|e| tf!("Dossier de destination impossible à créer : {e}", "Cannot create the destination folder: {e}"))?;
    let result = write_archive(&part_path, &found, level, progress);
    match result {
        Ok((packed, skipped, written)) => {
            fs::rename(&part_path, &final_path).map_err(|e| {
                let _ = fs::remove_file(&part_path);
                tf!("Archive terminée mais impossible à renommer : {e}", "Archive finished but cannot be renamed: {e}")
            })?;
            let original = written.iter().map(|f| f.size).sum();
            Ok(Created { path: final_path, files: written.len(), dirs: found.dirs.len(), original, packed, skipped, links: found.links, unreadable: found.unreadable })
        }
        Err(reason) => {
            let _ = fs::remove_file(&part_path);
            Err(reason)
        }
    }
}

/// Écrit l'archive : renvoie sa taille, les fichiers laissés de côté (avec la raison) et ceux qui y sont.
#[allow(clippy::type_complexity)]
fn write_archive(part_path: &Path, found: &Gathered, level: Level, progress: &dyn Fn(ProgressUpdate)) -> Result<(u64, Vec<(String, String)>, Vec<FileEntry>), String> {
    let file = File::options().write(true).create_new(true).open(part_path).map_err(|e| tf!("Archive impossible à créer : {e}", "Cannot create the archive: {e}"))?;
    let mut writer = ZipWriter::new(BufWriter::new(file));
    let write_error = |e: zip::result::ZipError| tf!("Écriture de l'archive impossible : {e}", "Cannot write the archive: {e}");
    for (dir, modified) in &found.dirs {
        let mut options = SimpleFileOptions::default().unix_permissions(0o755);
        if let Some(time) = modified.and_then(zip_time) {
            options = options.last_modified_time(time);
        }
        writer.add_directory(dir.as_str(), options).map_err(write_error)?;
    }
    let total: u64 = found.files.iter().map(|f| f.size).sum();
    let (mut done, mut last) = (0u64, Instant::now() - Duration::from_secs(1));
    let (mut skipped, mut written) = (Vec::new(), Vec::new());
    let mut buffer = vec![0u8; 256 * 1024];
    for (position, entry) in found.files.iter().enumerate() {
        let Ok(mut source) = File::open(&entry.path) else {
            skipped.push((entry.name.clone(), tr("illisible", "unreadable").to_string()));
            continue;
        };
        let mut options = options_for(level).unix_permissions(entry.mode).large_file(entry.size >= ZIP64_FROM);
        if let Some(time) = entry.modified.and_then(zip_time) {
            options = options.last_modified_time(time);
        }
        writer.start_file(entry.name.as_str(), options).map_err(write_error)?;
        loop {
            let read = match source.read(&mut buffer) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) => return Err(tf!("Lecture de « {} » impossible : {e}", "Cannot read “{}”: {e}", entry.name)),
            };
            writer.write_all(&buffer[..read]).map_err(|e| tf!("Écriture de l'archive impossible : {e}", "Cannot write the archive: {e}"))?;
            done += read as u64;
            if last.elapsed() > Duration::from_millis(120) {
                let fraction = if total == 0 { 0.0 } else { (done as f64 / total as f64).min(1.0) };
                progress(ProgressUpdate::new(fraction, tf!("Compression : {} sur {}", "Compressing: {} of {}", position + 1, found.files.len())));
                last = Instant::now();
            }
        }
        written.push(entry.clone());
    }
    let inner = writer.finish().map_err(write_error)?;
    let file = inner.into_inner().map_err(|e| tf!("Écriture de l'archive impossible : {e}", "Cannot write the archive: {e}"))?;
    file.sync_all().map_err(|e| tf!("Écriture de l'archive impossible : {e}", "Cannot write the archive: {e}"))?;
    let packed = fs::metadata(part_path).map(|m| m.len()).unwrap_or(0);
    Ok((packed, skipped, written))
}
