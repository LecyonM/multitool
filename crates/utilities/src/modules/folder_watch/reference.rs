//! Fichier de référence : l'état d'un dossier à un moment donné (JSON). Rangé par défaut dans les données de l'application,
//! à un nom qui dépend du dossier ; l'utilisateur peut aussi choisir un fichier (une clé USB, par exemple).
//! Écriture atomique (fichier provisoire puis renommage) ; un fichier qui n'est pas une référence n'est jamais écrasé.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use super::scan::{FileState, Method, Scan};
use crate::util::hex;
use multitool_core::i18n::tr;
use multitool_core::tf;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const FORMAT: &str = "multitool-folder-reference";
const VERSION: u32 = 1;
/// Taille au-delà de laquelle un fichier existant n'est pas pris pour une référence.
const MAX_REFERENCE_BYTES: u64 = 256 * 1024 * 1024;

/// L'état d'un dossier tel qu'il a été enregistré.
#[derive(Debug, Clone)]
pub struct Reference {
    /// Dossier d'origine (indication : la comparaison se fait sur des chemins relatifs).
    pub folder: String,
    /// Date d'enregistrement, en secondes depuis 1970.
    pub created: i64,
    pub method: Method,
    pub hidden: bool,
    pub exclude: Vec<String>,
    pub files: BTreeMap<String, FileState>,
}

/// Forme écrite dans le fichier (les fichiers sont des listes pour rester compacts).
#[derive(Serialize, Deserialize)]
struct Stored {
    format: String,
    version: u32,
    folder: String,
    created: i64,
    method: String,
    hidden: bool,
    exclude: Vec<String>,
    /// `[chemin, taille, date, empreinte ou null]`
    files: Vec<(String, u64, i64, Option<String>)>,
}

impl Reference {
    /// Référence à partir d'un relevé.
    pub fn from_scan(folder: &Path, created: i64, method: Method, hidden: bool, exclude: Vec<String>, scan: Scan) -> Self {
        Self { folder: folder.display().to_string(), created, method, hidden, exclude, files: scan.files }
    }

    pub fn total_size(&self) -> u64 {
        self.files.values().map(|f| f.size).sum()
    }
}

/// Nom du fichier de référence d'un dossier : `<nom du dossier>-<16 premiers signes de l'empreinte de son chemin>.json`.
pub fn default_file_name(folder: &Path) -> String {
    let text = folder.to_string_lossy();
    let key = if cfg!(windows) { text.to_lowercase() } else { text.to_string() };
    let digest = hex(&Sha256::digest(key.as_bytes()));
    let name = folder.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let slug: String = name.chars().map(|c| if c.is_alphanumeric() || matches!(c, '-' | '_') { c } else { '_' }).take(40).collect();
    let slug = if slug.is_empty() { "dossier".to_string() } else { slug };
    format!("{slug}-{}.json", &digest[..16])
}

/// Emplacement du fichier de référence : celui que l'utilisateur a donné, sinon un nom propre au dossier dans `store`.
pub fn location(folder: &Path, explicit: &str, store: &Path) -> PathBuf {
    let explicit = explicit.trim().trim_matches('"');
    if explicit.is_empty() {
        store.join("folder-references").join(default_file_name(folder))
    } else {
        PathBuf::from(explicit)
    }
}

fn parse(text: &str) -> Result<Reference, String> {
    let stored: Stored = serde_json::from_str(text).map_err(|e| tf!("La référence est illisible ou abîmée ({e}). Enregistrez-en une nouvelle.", "The reference is unreadable or damaged ({e}). Record a new one."))?;
    if stored.format != FORMAT {
        return Err(tr("Ce fichier n'est pas une référence de Multitool.", "This file is not a Multitool reference.").into());
    }
    if stored.version != VERSION {
        return Err(tr("Cette référence a été écrite par une autre version de Multitool : enregistrez-en une nouvelle.", "This reference was written by another version of Multitool: record a new one.").into());
    }
    let method = Method::from_id(&stored.method).ok_or_else(|| tr("Méthode inconnue dans la référence.", "Unknown method in the reference.").to_string())?;
    let files = stored.files.into_iter().map(|(path, size, mtime, hash)| (path, FileState { size, mtime, hash })).collect();
    Ok(Reference { folder: stored.folder, created: stored.created, method, hidden: stored.hidden, exclude: stored.exclude, files })
}

/// Lit la référence ; `Ok(None)` si le fichier n'existe pas.
pub fn read(path: &Path) -> Result<Option<Reference>, String> {
    match fs::read_to_string(path) {
        Ok(text) => parse(&text).map(Some),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(tf!("Référence illisible : {e}", "Cannot read the reference: {e}")),
    }
}

/// Écrit la référence. Refuse de remplacer un fichier existant qui n'est pas une référence de Multitool.
pub fn write(path: &Path, reference: &Reference) -> Result<(), String> {
    let not_a_reference = || {
        Err(tr(
            "Ce fichier existe déjà et n'est pas une référence de Multitool : il ne sera pas écrasé. Choisissez un autre nom.",
            "This file already exists and is not a Multitool reference: it will not be overwritten. Choose another name.",
        )
        .into())
    };
    match fs::metadata(path) {
        Ok(meta) if meta.is_dir() => return Err(tr("Ce chemin est un dossier : donnez un nom de fichier.", "This path is a folder: give a file name.").into()),
        // Une vraie référence pèse quelques mégaoctets ; un fichier bien plus gros n'en est pas une.
        Ok(meta) if meta.len() > MAX_REFERENCE_BYTES => return not_a_reference(),
        Ok(_) => {
            let bytes = fs::read(path).map_err(|e| tf!("Référence illisible : {e}", "Cannot read the reference: {e}"))?;
            let text = String::from_utf8_lossy(&bytes);
            // Une référence abîmée (le marqueur est encore là) peut être remplacée ; tout autre fichier est protégé.
            if parse(&text).is_err() && !text.contains(FORMAT) {
                return not_a_reference();
            }
        }
        Err(_) => {}
    }
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent).map_err(|e| tf!("Dossier de la référence impossible à créer : {e}", "Cannot create the reference folder: {e}"))?;
    }
    let stored = Stored {
        format: FORMAT.into(),
        version: VERSION,
        folder: reference.folder.clone(),
        created: reference.created,
        method: reference.method.id().into(),
        hidden: reference.hidden,
        exclude: reference.exclude.clone(),
        files: reference.files.iter().map(|(path, state)| (path.clone(), state.size, state.mtime, state.hash.clone())).collect(),
    };
    let text = serde_json::to_string(&stored).map_err(|e| e.to_string())?;
    let temp = PathBuf::from(format!("{}.tmp", path.display()));
    let written = fs::write(&temp, text).and_then(|()| fs::rename(&temp, path));
    written.map_err(|e| {
        let _ = fs::remove_file(&temp);
        tf!("Référence impossible à enregistrer : {e}", "Cannot save the reference: {e}")
    })
}
