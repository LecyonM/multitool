//! Lecture et extraction d'une archive zip, avec les protections qui comptent : chemins piégés (« zip-slip »), liens symboliques,
//! fichiers qui mentent sur leur taille, dossiers de destination redirigés par un lien, espace disque.

use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::modules::disk_tools::walk::is_link;
use multitool_core::i18n::tr;
use multitool_core::tf;
use multitool_core::ProgressUpdate;
use zip::read::ZipFile;
use zip::{CompressionMethod, ZipArchive};

/// Nombre maximal d'éléments d'une archive lue.
pub const MAX_ENTRIES: usize = 500_000;

/// Pourquoi un chemin d'archive est refusé.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathProblem {
    Empty,
    Absolute,
    Parent,
    Control,
    WindowsName,
}

impl PathProblem {
    pub fn label(self) -> String {
        match self {
            Self::Empty => tr("nom vide", "empty name"),
            Self::Absolute => tr("chemin absolu (vise un autre endroit que le dossier de destination)", "absolute path (aims at a place other than the destination folder)"),
            Self::Parent => tr("chemin qui remonte (« .. ») hors du dossier de destination", "path that climbs (“..”) out of the destination folder"),
            Self::Control => tr("caractère de contrôle dans le nom", "control character in the name"),
            Self::WindowsName => tr("nom interdit sous Windows", "name forbidden on Windows"),
        }
        .to_string()
    }
}

/// Pourquoi un élément ne sera pas extrait.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Problem {
    Path(PathProblem),
    Symlink,
    Encrypted,
    /// Méthode de compression non prise en charge (numéro de la méthode dans la norme zip).
    Method(u16),
}

impl Problem {
    pub fn label(self) -> String {
        match self {
            Self::Path(problem) => tf!("chemin refusé : {}", "path refused: {}", problem.label()),
            Self::Symlink => tr("lien symbolique (jamais recréé)", "symbolic link (never recreated)").to_string(),
            Self::Encrypted => tr("chiffré par mot de passe (non pris en charge)", "password-protected (not supported)").to_string(),
            Self::Method(code) => tf!("compression « {} » non prise en charge", "“{}” compression not supported", method_name(code)),
        }
    }

    /// Vrai pour un chemin piégé : ce sont les cas qui méritent une alerte.
    pub fn is_trap(self) -> bool {
        matches!(self, Self::Path(PathProblem::Absolute | PathProblem::Parent)) || self == Self::Symlink
    }
}

fn method_name(code: u16) -> String {
    match code {
        9 => "Deflate64".into(),
        12 => "bzip2".into(),
        14 => "LZMA".into(),
        93 => "Zstandard".into(),
        95 => "XZ".into(),
        98 => "PPMd".into(),
        99 => "AES".into(),
        other => tf!("méthode {other}", "method {other}"),
    }
}

/// Vrai pour un nom que Windows refuse (caractères interdits, nom réservé, point ou espace final).
fn windows_forbidden(part: &str) -> bool {
    if part.chars().any(|c| matches!(c, '<' | '>' | ':' | '"' | '|' | '?' | '*')) || part.ends_with(' ') || part.ends_with('.') {
        return true;
    }
    let stem = part.split('.').next().unwrap_or("").to_ascii_uppercase();
    let numbered = |prefix: &str| stem.strip_prefix(prefix).is_some_and(|n| n.len() == 1 && matches!(n.as_bytes()[0], b'1'..=b'9'));
    matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$") || numbered("COM") || numbered("LPT")
}

/// Chemin relatif sûr d'un nom d'élément, ou la raison du refus. Les « \ » comptent pour des « / » (comme dans les outils
/// courants) ; « .. » est refusé n'importe où, un chemin absolu ou une lettre de lecteur aussi, sur tous les systèmes.
/// `windows` ajoute les règles des noms de fichiers Windows.
pub fn safe_relative(name: &str, windows: bool) -> Result<PathBuf, PathProblem> {
    let name = name.replace('\\', "/");
    if name.chars().any(char::is_control) {
        return Err(PathProblem::Control);
    }
    if name.starts_with('/') {
        return Err(PathProblem::Absolute);
    }
    let mut path = PathBuf::new();
    let mut count = 0;
    for part in name.split('/') {
        match part {
            "" | "." => {}
            ".." => return Err(PathProblem::Parent),
            part => {
                let drive = part.len() == 2 && part.as_bytes()[0].is_ascii_alphabetic() && part.as_bytes()[1] == b':';
                if count == 0 && drive {
                    return Err(PathProblem::Absolute);
                }
                if windows && windows_forbidden(part) {
                    return Err(PathProblem::WindowsName);
                }
                path.push(part);
                count += 1;
            }
        }
    }
    if count == 0 {
        Err(PathProblem::Empty)
    } else {
        Ok(path)
    }
}

/// Premier dossier (ou fichier) d'un chemin d'archive : `a/b/c.txt` → `a`.
pub fn top_of(name: &str) -> String {
    name.replace('\\', "/").split('/').find(|part| !part.is_empty() && *part != ".").unwrap_or("").to_string()
}

/// Un élément de l'archive, tel que la liste le montre.
#[derive(Debug, Clone)]
pub struct EntryInfo {
    pub name: String,
    pub dir: bool,
    pub size: u64,
    pub packed: u64,
    pub modified: String,
    pub problem: Option<Problem>,
}

/// Contenu d'une archive.
#[derive(Debug)]
pub struct Inspection {
    pub entries: Vec<EntryInfo>,
    pub comment: String,
    pub archive_size: u64,
}

fn zip_error(error: zip::result::ZipError) -> String {
    tf!("archive illisible ({error})", "unreadable archive ({error})")
}

/// Ouvre l'archive ; l'erreur dit ce qui ne va pas.
pub fn open(path: &Path) -> Result<ZipArchive<BufReader<File>>, String> {
    let meta = fs::metadata(path).map_err(|_| tr("Archive introuvable : vérifiez le chemin.", "Archive not found: check the path.").to_string())?;
    if !meta.is_file() {
        return Err(tr("Ce chemin est un dossier : choisissez un fichier .zip.", "This path is a folder: choose a .zip file.").into());
    }
    let file = File::open(path).map_err(|e| tf!("Archive illisible : {e}", "Unreadable archive: {e}"))?;
    let archive = ZipArchive::new(BufReader::new(file)).map_err(|e| {
        tf!(
            "Ce fichier n'est pas une archive zip lisible ({e}). Seuls les fichiers .zip sont pris en charge (ni .rar, ni .7z, ni .tar.gz).",
            "This file is not a readable zip archive ({e}). Only .zip files are supported (not .rar, .7z or .tar.gz)."
        )
    })?;
    if archive.len() > MAX_ENTRIES {
        return Err(tf!("Cette archive compte plus de {MAX_ENTRIES} éléments : trop pour cet outil.", "This archive holds more than {MAX_ENTRIES} items: too many for this tool."));
    }
    Ok(archive)
}

/// Ce qui empêche d'extraire un élément, d'après ses seules informations (rien n'est décompressé).
fn classify<R: Read>(file: &ZipFile<'_, R>) -> Option<Problem> {
    if let Err(problem) = safe_relative(file.name(), cfg!(windows)) {
        return Some(Problem::Path(problem));
    }
    if file.is_symlink() {
        return Some(Problem::Symlink);
    }
    if file.encrypted() {
        return Some(Problem::Encrypted);
    }
    match file.compression() {
        CompressionMethod::Stored | CompressionMethod::Deflated => None,
        #[allow(deprecated)]
        other => Some(Problem::Method(other.to_u16())),
    }
}

fn dos_time_text(file: &ZipFile<'_, impl Read>) -> String {
    file.last_modified().map(|d| format!("{:04}-{:02}-{:02} {:02}:{:02}", d.year(), d.month(), d.day(), d.hour(), d.minute())).unwrap_or_default()
}

/// Date d'un élément (heure locale, comme l'écrivent les outils zip) en heure du système ; `None` si elle n'a pas de sens.
pub fn system_time(date: zip::DateTime) -> Option<std::time::SystemTime> {
    let civil = jiff::civil::DateTime::new(i16::try_from(date.year()).ok()?, i8::try_from(date.month()).ok()?, i8::try_from(date.day()).ok()?, i8::try_from(date.hour()).ok()?, i8::try_from(date.minute()).ok()?, i8::try_from(date.second()).ok()?, 0).ok()?;
    Some(civil.to_zoned(jiff::tz::TimeZone::system()).ok()?.timestamp().into())
}

/// Lit la liste des éléments d'une archive sans rien décompresser.
pub fn inspect(path: &Path) -> Result<Inspection, String> {
    let mut archive = open(path)?;
    let archive_size = fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    let comment = String::from_utf8_lossy(archive.comment()).trim().to_string();
    let mut entries = Vec::with_capacity(archive.len());
    for index in 0..archive.len() {
        let file = archive.by_index_raw(index).map_err(zip_error)?;
        entries.push(EntryInfo {
            name: file.name().to_string(),
            dir: file.is_dir(),
            size: file.size(),
            packed: file.compressed_size(),
            modified: dos_time_text(&file),
            problem: classify(&file),
        });
    }
    Ok(Inspection { entries, comment, archive_size })
}

/// Éléments demandés : des fichiers précis, ou tout ce qui se trouve sous un premier dossier.
#[derive(Debug, Default)]
pub struct Wanted {
    names: HashSet<String>,
    groups: HashSet<String>,
}

impl Wanted {
    /// Clés des lignes cochées : `f:<nom de l'élément>` ou `g:<premier dossier>`.
    pub fn from_keys(keys: &[String]) -> Self {
        let mut wanted = Self::default();
        for key in keys {
            if let Some(name) = key.strip_prefix("f:") {
                wanted.names.insert(name.to_string());
            } else if let Some(top) = key.strip_prefix("g:") {
                wanted.groups.insert(top.to_string());
            }
        }
        wanted
    }

    pub fn matches(&self, name: &str) -> bool {
        self.names.contains(name) || self.groups.contains(&top_of(name))
    }
}

/// Ce que l'extraction a fait.
#[derive(Debug, Default)]
pub struct Report {
    pub files: usize,
    pub folders: usize,
    pub bytes: u64,
    /// (élément, raison) pour ce qui n'a pas été extrait.
    pub skipped: Vec<(String, String)>,
}

enum Outcome {
    Folder,
    File(u64),
    Exists,
}

/// Extrait les éléments demandés dans `root`. Ne remplace un fichier existant que si `overwrite` ; ne recrée jamais de lien.
pub fn extract(archive_path: &Path, root: &Path, wanted: &Wanted, overwrite: bool, progress: &dyn Fn(ProgressUpdate)) -> Result<Report, String> {
    let mut archive = open(archive_path)?;
    let mut report = Report::default();
    let mut plan: Vec<(usize, String)> = Vec::new();
    let mut needed = 0u64;
    for index in 0..archive.len() {
        let file = archive.by_index_raw(index).map_err(zip_error)?;
        let name = file.name().to_string();
        if !wanted.matches(&name) {
            continue;
        }
        if let Some(problem) = classify(&file) {
            report.skipped.push((name, problem.label()));
            continue;
        }
        if file.is_file() {
            needed += file.size();
        }
        plan.push((index, name));
    }
    if plan.is_empty() {
        return Err(tr("Aucun des éléments cochés ne peut être extrait.", "None of the ticked items can be extracted.").into());
    }
    ensure_space(needed, free_space(root))?;
    fs::create_dir_all(root).map_err(|e| tf!("Dossier de destination impossible à créer : {e}", "Cannot create the destination folder: {e}"))?;
    let mut meter = Meter::new(needed, progress);
    for (position, (index, name)) in plan.iter().enumerate() {
        meter.step(&tf!("Extraction : {} sur {}", "Extracting: {} of {}", position + 1, plan.len()));
        match extract_one(&mut archive, *index, root, overwrite, &mut meter) {
            Ok(Outcome::Folder) => report.folders += 1,
            Ok(Outcome::File(bytes)) => {
                report.files += 1;
                report.bytes += bytes;
            }
            Ok(Outcome::Exists) => report.skipped.push((name.clone(), tr("existe déjà (non remplacé)", "already exists (not replaced)").to_string())),
            Err(reason) => report.skipped.push((name.clone(), reason)),
        }
    }
    Ok(report)
}

/// Refuse l'extraction quand on sait qu'il n'y a pas assez de place (`free` inconnu : on laisse faire).
pub fn ensure_space(needed: u64, free: Option<u64>) -> Result<(), String> {
    match free {
        Some(free) if needed > free => Err(tf!(
            "Espace insuffisant à destination : il faut {} et il reste {}.",
            "Not enough space at the destination: {} are needed and {} are left.",
            multitool_core::format_size(needed),
            multitool_core::format_size(free)
        )),
        _ => Ok(()),
    }
}

/// Compte les octets écrits et en fait un avancement.
struct Meter<'a> {
    total: u64,
    done: u64,
    message: String,
    last: Instant,
    progress: &'a dyn Fn(ProgressUpdate),
}

impl<'a> Meter<'a> {
    fn new(total: u64, progress: &'a dyn Fn(ProgressUpdate)) -> Self {
        Self { total, done: 0, message: String::new(), last: Instant::now() - Duration::from_secs(1), progress }
    }

    fn step(&mut self, message: &str) {
        self.message = message.to_string();
        self.report(true);
    }

    fn add(&mut self, bytes: u64) {
        self.done += bytes;
        self.report(false);
    }

    fn report(&mut self, force: bool) {
        if force || self.last.elapsed() > Duration::from_millis(120) {
            let fraction = if self.total == 0 { 0.0 } else { (self.done as f64 / self.total as f64).min(1.0) };
            (self.progress)(ProgressUpdate::new(fraction, self.message.clone()));
            self.last = Instant::now();
        }
    }
}

/// Aucun dossier du chemin (sous `root`) ne doit être un lien, ni un fichier : on écrirait ailleurs que prévu.
fn check_no_links(root: &Path, relative: &Path) -> Result<(), String> {
    let mut path = root.to_path_buf();
    let count = relative.components().count();
    for (position, part) in relative.components().enumerate() {
        path.push(part);
        if position + 1 == count {
            break;
        }
        if let Ok(meta) = fs::symlink_metadata(&path) {
            if is_link(&meta) {
                return Err(tr("un dossier de destination est un lien : extraction refusée (elle écrirait ailleurs)", "a destination folder is a link: extraction refused (it would write elsewhere)").into());
            }
            if !meta.is_dir() {
                return Err(tr("un fichier porte le nom d'un dossier à créer", "a file has the name of a folder to create").into());
            }
        }
    }
    Ok(())
}

fn extract_one(archive: &mut ZipArchive<BufReader<File>>, index: usize, root: &Path, overwrite: bool, meter: &mut Meter) -> Result<Outcome, String> {
    let mut file = archive.by_index(index).map_err(|e| tf!("lecture impossible ({e})", "cannot be read ({e})"))?;
    let relative = safe_relative(file.name(), cfg!(windows)).map_err(PathProblem::label)?;
    check_no_links(root, &relative)?;
    let target = root.join(&relative);
    let fail = |what: &str, e: io::Error| tf!("{what} ({e})", "{what} ({e})");
    if file.is_dir() {
        fs::create_dir_all(&target).map_err(|e| fail(tr("dossier impossible à créer", "cannot create the folder"), e))?;
        return Ok(Outcome::Folder);
    }
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent).map_err(|e| fail(tr("dossier impossible à créer", "cannot create the folder"), e))?;
    }
    if let Ok(meta) = fs::symlink_metadata(&target) {
        if is_link(&meta) || meta.is_dir() {
            return Err(tr("la destination est un lien ou un dossier", "the destination is a link or a folder").into());
        }
        if !overwrite {
            return Ok(Outcome::Exists);
        }
        fs::remove_file(&target).map_err(|e| fail(tr("fichier existant impossible à remplacer", "cannot replace the existing file"), e))?;
    }
    // `create_new` refuse d'ouvrir un fichier qui existerait déjà : jamais d'écrasement par mégarde, jamais de lien suivi.
    let mut out = OpenOptions::new().write(true).create_new(true).open(&target).map_err(|e| fail(tr("écriture impossible", "cannot write"), e))?;
    let declared = file.size();
    let mode = file.unix_mode();
    let modified = file.last_modified().and_then(system_time);
    let copied = copy_checked(&mut file, &mut out, declared, meter);
    if copied.is_ok() {
        if let Some(time) = modified {
            // La date est un confort : si le système la refuse, le fichier reste correct.
            let _ = out.set_modified(time);
        }
    }
    drop(out);
    match copied {
        Ok(()) => {
            restore_mode(&target, mode);
            Ok(Outcome::File(declared))
        }
        Err(reason) => {
            let _ = fs::remove_file(&target);
            Err(reason)
        }
    }
}

/// Copie exactement `declared` octets : une archive qui annonce une taille et en livre davantage (ou moins) est refusée,
/// ce qui borne l'espace qu'une archive piégée peut remplir. La somme de contrôle est vérifiée par la bibliothèque en fin de lecture.
fn copy_checked(from: &mut impl Read, to: &mut impl Write, declared: u64, meter: &mut Meter) -> Result<(), String> {
    let mut buffer = vec![0u8; 256 * 1024];
    let mut limited = from.take(declared.saturating_add(1));
    let mut total = 0u64;
    loop {
        let read = limited.read(&mut buffer).map_err(|e| tf!("contenu corrompu ({e})", "corrupted content ({e})"))?;
        if read == 0 {
            break;
        }
        to.write_all(&buffer[..read]).map_err(|e| tf!("écriture impossible ({e})", "cannot write ({e})"))?;
        total += read as u64;
        meter.add(read as u64);
    }
    if total != declared {
        return Err(tr("taille réelle différente de la taille annoncée (archive corrompue ou piégée)", "actual size differs from the declared size (corrupted or trapped archive)").into());
    }
    Ok(())
}

/// Rend au fichier ses droits d'accès Unix (sans les bits spéciaux setuid, setgid et sticky) ; le propriétaire garde lecture et écriture.
#[cfg(unix)]
fn restore_mode(target: &Path, mode: Option<u32>) {
    use std::os::unix::fs::PermissionsExt;
    if let Some(mode) = mode {
        let _ = fs::set_permissions(target, fs::Permissions::from_mode((mode & 0o777) | 0o600));
    }
}

#[cfg(not(unix))]
fn restore_mode(_target: &Path, _mode: Option<u32>) {}

/// Retire le préfixe « \\?\ » que Windows ajoute aux chemins canoniques (les points de montage n'en ont pas).
fn plain(path: PathBuf) -> PathBuf {
    let text = path.to_string_lossy();
    match text.strip_prefix(r"\\?\") {
        Some(rest) => PathBuf::from(rest),
        None => path,
    }
}

/// Espace libre du disque qui porte `path` (ou son premier dossier existant) ; `None` si on ne le sait pas.
pub fn free_space(path: &Path) -> Option<u64> {
    let mut probe = path;
    while !probe.exists() {
        probe = probe.parent()?;
    }
    let probe = plain(probe.canonicalize().ok()?);
    let disks = sysinfo::Disks::new_with_refreshed_list();
    disks.list().iter().filter(|d| probe.starts_with(d.mount_point())).max_by_key(|d| d.mount_point().as_os_str().len()).map(|d| d.available_space())
}
