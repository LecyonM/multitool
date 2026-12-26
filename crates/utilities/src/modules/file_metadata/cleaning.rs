//! Création d'une copie nettoyée d'un fichier, puis vérification : la copie est relue, elle ne doit plus contenir
//! aucune information, et l'image (ou le reste du document) doit être identique à l'original.
//! L'original n'est jamais modifié, et une copie qui ne passe pas la vérification est supprimée.

use std::fs::{self, File};
use std::io::{Cursor, Write};
use std::path::{Path, PathBuf};

use multitool_core::i18n::tr;
use multitool_core::tf;

use super::model::{Format, Report};
use super::scan::{format_of, load};
use super::{images, office, pdf};

/// Au-delà, les pixels ne sont pas décodés pour comparaison (mémoire).
const MAX_PIXEL_CHECK: usize = 64 * 1024 * 1024;

pub struct Cleaned {
    pub output: PathBuf,
    /// Nombre d'informations retirées.
    pub removed: usize,
    /// Ce que la vérification a constaté.
    pub verified: String,
}

/// Premier nom libre : `nom (nettoyé).ext`, puis `nom (nettoyé) (2).ext`… (rien n'est jamais remplacé).
pub fn free_name(dir: &Path, stem: &str, ext: &str, suffix: &str) -> PathBuf {
    let dotted = if ext.is_empty() { String::new() } else { format!(".{ext}") };
    let mut n = 1;
    loop {
        let name = match n {
            1 => format!("{stem}{suffix}{dotted}"),
            _ => format!("{stem}{suffix} ({n}){dotted}"),
        };
        let path = dir.join(name);
        if fs::symlink_metadata(&path).is_err() && fs::symlink_metadata(part_path(&path)).is_err() {
            return path;
        }
        n += 1;
    }
}

fn part_path(path: &Path) -> PathBuf {
    let mut name = path.file_name().map(|n| n.to_os_string()).unwrap_or_default();
    name.push(".part");
    path.with_file_name(name)
}

/// Écrit la copie nettoyée de `src` à l'emplacement `dest` (qui ne doit pas exister).
pub fn clean_file(src: &Path, dest: &Path, keep_orientation: bool) -> Result<Cleaned, String> {
    let format = format_of(src).ok_or_else(|| tr("format non pris en charge", "unsupported format").to_string())?;
    let before = read_report(src, format)?;
    if let Some(reason) = &before.blocked {
        return Err(reason.clone());
    }
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let part = part_path(dest);
    let result = write_and_verify(src, &part, format, keep_orientation).map(|verified| Cleaned { output: dest.to_path_buf(), removed: before.items.len(), verified });
    match result {
        Ok(cleaned) => {
            fs::rename(&part, dest).map_err(|e| {
                let _ = fs::remove_file(&part);
                e.to_string()
            })?;
            Ok(cleaned)
        }
        Err(e) => {
            let _ = fs::remove_file(&part);
            Err(e)
        }
    }
}

fn read_report(path: &Path, format: Format) -> Result<Report, String> {
    match format {
        Format::OoXml | Format::OpenDocument => office::read(path),
        Format::Pdf => pdf::read(&load(path)?),
        image => images::read(image, &load(path)?),
    }
}

fn write_and_verify(src: &Path, part: &Path, format: Format, keep_orientation: bool) -> Result<String, String> {
    match format {
        Format::OoXml | Format::OpenDocument => {
            office::clean(src, part, keep_orientation)?;
            let after = office::read(part)?;
            ensure_empty(&after)?;
            let untouched = office::verify_untouched(src, part)?;
            Ok(tf!("relue : plus aucune information ; {untouched} autre(s) élément(s) du document identiques", "re-read: no information left; {untouched} other item(s) of the document identical"))
        }
        Format::Pdf => {
            let original = load(src)?;
            let cleaned = pdf::clean(&original)?;
            write_new(part, &cleaned)?;
            ensure_empty(&pdf::read(&cleaned)?)?;
            if cleaned.len() != original.len() {
                return Err(tr("la longueur du PDF a changé", "the PDF length changed").into());
            }
            Ok(tr("relu : plus aucune information ; contenu et longueur du PDF identiques", "re-read: no information left; PDF content and length identical").into())
        }
        image => {
            let original = load(src)?;
            let cleaned = images::clean(image, &original, keep_orientation)?;
            write_new(part, &cleaned)?;
            ensure_empty(&images::read(image, &cleaned)?)?;
            Ok(match same_pixels(image, &original, &cleaned) {
                Some(true) => tr("relue : plus aucune information ; image identique pixel pour pixel", "re-read: no information left; image identical pixel for pixel").into(),
                Some(false) => return Err(tr("l'image décodée n'est plus identique à l'original", "the decoded image is no longer identical to the original").into()),
                None => tr("relue : plus aucune information ; pixels non comparés (image trop grande ou format de codage rare)", "re-read: no information left; pixels not compared (image too big or rare coding)").into(),
            })
        }
    }
}

fn write_new(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let mut file = File::options().write(true).create_new(true).open(path).map_err(|e| e.to_string())?;
    file.write_all(bytes).and_then(|_| file.sync_all()).map_err(|e| e.to_string())
}

pub(super) fn ensure_empty(report: &Report) -> Result<(), String> {
    if report.items.is_empty() {
        return Ok(());
    }
    let names: Vec<&str> = report.items.iter().take(3).map(|i| i.name.as_str()).collect();
    Err(tf!("après nettoyage, il reste {} information(s) ({}…)", "after cleaning, {} piece(s) of information remain ({}…)", report.items.len(), names.join(", ")))
}

/// Compare les pixels décodés de l'original et de la copie ; `None` si l'original ne peut pas être décodé ici.
fn same_pixels(format: Format, original: &[u8], cleaned: &[u8]) -> Option<bool> {
    if original.len() > MAX_PIXEL_CHECK {
        return None;
    }
    let before = decode(format, original)?;
    Some(decode(format, cleaned).is_some_and(|after| after == before))
}

fn decode(format: Format, data: &[u8]) -> Option<(u32, u32, Vec<u8>)> {
    match format {
        Format::Jpeg => {
            let mut decoder = jpeg_decoder::Decoder::new(Cursor::new(data));
            let pixels = decoder.decode().ok()?;
            let info = decoder.info()?;
            Some((info.width as u32, info.height as u32, pixels))
        }
        Format::Png | Format::Webp => {
            let kind = if format == Format::Png { image::ImageFormat::Png } else { image::ImageFormat::WebP };
            let decoded = image::load_from_memory_with_format(data, kind).ok()?;
            Some((decoded.width(), decoded.height(), decoded.as_bytes().to_vec()))
        }
        _ => None,
    }
}
