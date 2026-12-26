//! Examen des fichiers : reconnaissance du format d'après le contenu, lecture des informations, liste des fichiers d'un dossier.

use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

use multitool_core::format_size;
use multitool_core::i18n::tr;
use multitool_core::tf;

use super::model::{Format, Report};
use super::{images, office, pdf};
use crate::modules::disk_tools::walk::{is_link, walk_files, Limits};

/// Un fichier de plus que cette taille n'est pas lu (il faut le charger en mémoire pour le nettoyer).
pub const MAX_LOAD: u64 = 512 * 1024 * 1024;
/// Nombre maximal de fichiers examinés dans un dossier.
pub const MAX_FILES: usize = 3000;

/// Extensions examinées dans un dossier (pour un fichier choisi à la main, le contenu seul décide).
const EXTENSIONS: &[&str] = &[
    "jpg", "jpeg", "jpe", "png", "webp", "pdf", "docx", "docm", "dotx", "dotm", "xlsx", "xlsm", "xltx", "xltm", "pptx", "pptm", "potx", "ppsx", "odt", "ods", "odp", "odg", "ott", "ots", "otp",
];

pub enum Outcome {
    Read(Report),
    /// Format que l'outil ne traite pas (avec ce qu'il faut savoir).
    Unsupported(String),
    Failed(String),
}

pub struct Examined {
    pub path: PathBuf,
    pub size: u64,
    pub outcome: Outcome,
}

impl Examined {
    pub fn report(&self) -> Option<&Report> {
        match &self.outcome {
            Outcome::Read(report) => Some(report),
            _ => None,
        }
    }
}

pub fn has_candidate_extension(path: &Path) -> bool {
    path.extension().and_then(|e| e.to_str()).is_some_and(|e| EXTENSIONS.contains(&e.to_ascii_lowercase().as_str()))
}

pub fn load(path: &Path) -> Result<Vec<u8>, String> {
    let size = std::fs::metadata(path).map_err(|e| e.to_string())?.len();
    if size > MAX_LOAD {
        return Err(tf!("fichier trop volumineux ({}) : limite {}", "file too big ({}): limit {}", format_size(size), format_size(MAX_LOAD)));
    }
    std::fs::read(path).map_err(|e| e.to_string())
}

fn head(path: &Path) -> Result<Vec<u8>, String> {
    let mut buffer = Vec::new();
    File::open(path).map_err(|e| e.to_string())?.take(1024).read_to_end(&mut buffer).map_err(|e| e.to_string())?;
    Ok(buffer)
}

fn unsupported_hint(head: &[u8], path: &Path) -> String {
    let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("").to_ascii_lowercase();
    if head.starts_with(&[0xD0, 0xCF, 0x11, 0xE0]) {
        return tr("ancien format Office (.doc, .xls, .ppt) : enregistrez-le en .docx, .xlsx ou .pptx", "old Office format (.doc, .xls, .ppt): save it as .docx, .xlsx or .pptx").into();
    }
    if matches!(ext.as_str(), "heic" | "heif" | "tif" | "tiff" | "gif" | "bmp" | "avif") {
        return tr("format d'image non pris en charge : convertissez-le en JPEG ou en PNG", "unsupported image format: convert it to JPEG or PNG").into();
    }
    tr("format non pris en charge (JPEG, PNG, WebP, PDF, Office et LibreOffice le sont)", "unsupported format (JPEG, PNG, WebP, PDF, Office and LibreOffice are supported)").into()
}

/// Reconnaît le format (d'après le contenu) et lit les informations.
pub fn examine(path: &Path) -> Examined {
    let size = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    let outcome = match inspect(path) {
        Ok(Some(report)) => Outcome::Read(report),
        Ok(None) => Outcome::Unsupported(head(path).map(|h| unsupported_hint(&h, path)).unwrap_or_default()),
        Err(e) => Outcome::Failed(e),
    };
    Examined { path: path.to_path_buf(), size, outcome }
}

/// `Ok(None)` : format non pris en charge.
fn inspect(path: &Path) -> Result<Option<Report>, String> {
    let head = head(path)?;
    if let Some(format) = images::sniff(&head) {
        return images::read(format, &load(path)?).map(Some);
    }
    if head.windows(5).any(|w| w == b"%PDF-") {
        return pdf::read(&load(path)?).map(Some);
    }
    if head.starts_with(b"PK\x03\x04") && office::detect(path).is_some() {
        return office::read(path).map(Some);
    }
    Ok(None)
}

/// Format d'un fichier d'après son contenu.
pub fn format_of(path: &Path) -> Option<Format> {
    let head = head(path).ok()?;
    if let Some(format) = images::sniff(&head) {
        return Some(format);
    }
    if head.windows(5).any(|w| w == b"%PDF-") {
        return Some(Format::Pdf);
    }
    head.starts_with(b"PK\x03\x04").then(|| office::detect(path)).flatten()
}

/// Fichiers à examiner dans un dossier ; renvoie aussi si la liste a été tronquée.
pub fn candidates(folder: &Path, recursive: bool) -> (Vec<PathBuf>, bool) {
    let mut found: Vec<PathBuf> = Vec::new();
    let mut truncated = false;
    if recursive {
        let stats = walk_files(
            folder,
            &Limits::default(),
            |path, _, _| {
                if has_candidate_extension(path) {
                    if found.len() < MAX_FILES {
                        found.push(path.to_path_buf());
                    } else {
                        truncated = true;
                    }
                }
            },
            |_| {},
        );
        truncated |= stats.truncated;
    } else if let Ok(entries) = std::fs::read_dir(folder) {
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = std::fs::symlink_metadata(&path) else { continue };
            if meta.is_file() && !is_link(&meta) && has_candidate_extension(&path) {
                if found.len() < MAX_FILES {
                    found.push(path);
                } else {
                    truncated = true;
                }
            }
        }
    }
    found.sort();
    (found, truncated)
}
