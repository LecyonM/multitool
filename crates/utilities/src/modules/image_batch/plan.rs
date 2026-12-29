//! Réglages, dimensions cibles, liste des images d'un dossier et noms des copies.

use std::path::{Path, PathBuf};

use multitool_core::i18n::tr;
use multitool_core::tf;
use multitool_core::{Input, UtilityError};
use serde::{Deserialize, Serialize};

use super::codec::{self, Header, Kind, Out};
use crate::modules::disk_tools::walk::{is_link, walk_files, Limits};
use crate::util::free_name;

/// Nombre maximal d'images examinées dans un dossier.
pub const MAX_FILES: usize = 3000;

/// Extensions examinées dans un dossier (pour un fichier choisi à la main, le contenu seul décide).
const EXTENSIONS: &[&str] = &["jpg", "jpeg", "jpe", "jfif", "png", "gif", "bmp", "webp"];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Format {
    /// Même format qu'à l'origine (le GIF et le BMP deviennent des PNG).
    Keep,
    To(Out),
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub enum Resize {
    None,
    /// Tient dans un cadre de `width` × `height` (0 = pas de limite de ce côté), sans jamais agrandir.
    Fit { width: u32, height: u32 },
    /// Pourcentage des dimensions (1 à 100).
    Percent(u32),
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Settings {
    pub format: Format,
    pub quality: u8,
    pub resize: Resize,
}

fn bad(message: impl Into<String>) -> UtilityError {
    UtilityError::InvalidInput(message.into())
}

fn whole(input: &Input, key: &str, label: &str, min: f64, max: f64) -> Result<u32, UtilityError> {
    let Some(value) = input.number(key) else { return Ok(0) };
    if !value.is_finite() || value.fract() != 0.0 || value < min || value > max {
        return Err(bad(tf!("{label} : entier entre {min} et {max} attendu.", "{label}: a whole number between {min} and {max} is expected.")));
    }
    Ok(value as u32)
}

impl Settings {
    pub fn from_input(input: &Input) -> Result<Settings, UtilityError> {
        let format = match input.string("output_format").as_str() {
            "" | "keep" => Format::Keep,
            "jpeg" => Format::To(Out::Jpeg),
            "png" => Format::To(Out::Png),
            "webp" => Format::To(Out::Webp),
            other => return Err(bad(tf!("Format de sortie inconnu : « {other} ».", "Unknown output format: “{other}”."))),
        };
        let quality = match input.number("quality") {
            None => 80,
            Some(q) if q.is_finite() && q.fract() == 0.0 && (1.0..=100.0).contains(&q) => q as u8,
            Some(_) => return Err(bad(tr("Qualité : entier entre 1 et 100 attendu.", "Quality: a whole number between 1 and 100 is expected."))),
        };
        let resize = match input.string("resize").as_str() {
            "" | "none" => Resize::None,
            "fit" => {
                let width = whole(input, "width", tr("Largeur maximale", "Maximum width"), 0.0, 65535.0)?;
                let height = whole(input, "height", tr("Hauteur maximale", "Maximum height"), 0.0, 65535.0)?;
                if width == 0 && height == 0 {
                    return Err(bad(tr("Indiquez une largeur maximale, une hauteur maximale, ou les deux.", "Give a maximum width, a maximum height, or both.")));
                }
                Resize::Fit { width, height }
            }
            "percent" => {
                let percent = whole(input, "percent", tr("Pourcentage", "Percentage"), 1.0, 100.0)?;
                if percent == 0 {
                    return Err(bad(tr("Indiquez un pourcentage entre 1 et 100.", "Give a percentage between 1 and 100.")));
                }
                Resize::Percent(percent)
            }
            other => return Err(bad(tf!("Réduction inconnue : « {other} ».", "Unknown reduction: “{other}”."))),
        };
        Ok(Settings { format, quality, resize })
    }

    /// Format de sortie pour une image d'entrée de ce format.
    pub fn out_for(&self, kind: Kind) -> Out {
        match self.format {
            Format::To(out) => out,
            Format::Keep => match kind {
                Kind::Jpeg => Out::Jpeg,
                Kind::Webp => Out::Webp,
                Kind::Png | Kind::Gif | Kind::Bmp => Out::Png,
            },
        }
    }

    /// Phrase qui résume les réglages.
    pub fn describe(&self) -> String {
        let format = match self.format {
            Format::Keep => tr("même format (GIF et BMP en PNG)", "same format (GIF and BMP as PNG)").to_string(),
            Format::To(Out::Jpeg) => tf!("JPEG (qualité {})", "JPEG (quality {})", self.quality),
            Format::To(Out::Png) => tr("PNG (sans perte)", "PNG (lossless)").to_string(),
            Format::To(Out::Webp) => tr("WebP (sans perte)", "WebP (lossless)").to_string(),
        };
        let quality = match self.format {
            Format::Keep => tf!(" ; JPEG en qualité {}", " ; JPEG at quality {}", self.quality),
            _ => String::new(),
        };
        let resize = match self.resize {
            Resize::None => tr("taille inchangée", "size unchanged").to_string(),
            Resize::Fit { width, height } => match (width, height) {
                (w, 0) => tf!("réduite à {w} px de large au plus", "reduced to {w} px wide at most"),
                (0, h) => tf!("réduite à {h} px de haut au plus", "reduced to {h} px high at most"),
                (w, h) => tf!("réduite pour tenir dans {w} × {h} px", "reduced to fit within {w} × {h} px"),
            },
            Resize::Percent(p) => tf!("réduite à {p} %", "reduced to {p}%"),
        };
        tf!("{format}{quality} ; {resize}", "{format}{quality}; {resize}")
    }
}

/// Dimensions d'arrivée pour une image qui, une fois redressée, mesure `upright`. Jamais plus grande qu'à l'origine.
pub fn target_size(upright: (u32, u32), resize: Resize) -> (u32, u32) {
    let (w, h) = (upright.0.max(1) as f64, upright.1.max(1) as f64);
    let scale = match resize {
        Resize::None => 1.0,
        Resize::Percent(p) => p as f64 / 100.0,
        Resize::Fit { width, height } => {
            let by_width = if width == 0 { f64::INFINITY } else { width as f64 / w };
            let by_height = if height == 0 { f64::INFINITY } else { height as f64 / h };
            by_width.min(by_height)
        }
    };
    if scale >= 1.0 {
        return upright;
    }
    (((w * scale).round() as u32).max(1), ((h * scale).round() as u32).max(1))
}

/// Une image examinée : son en-tête, ou la raison pour laquelle elle ne sera pas traitée.
pub struct Examined {
    pub path: PathBuf,
    pub size: u64,
    pub header: Result<Header, String>,
}

pub fn examine(path: &Path) -> Examined {
    let size = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    Examined { path: path.to_path_buf(), size, header: codec::read_header(path) }
}

fn has_image_extension(path: &Path) -> bool {
    path.extension().and_then(|e| e.to_str()).is_some_and(|e| EXTENSIONS.contains(&e.to_ascii_lowercase().as_str()))
}

/// Chemin sans `..` ni lien : sert à comparer deux dossiers (à défaut, le chemin tel quel).
pub fn canonical(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).map(crate::util::without_verbatim_prefix).unwrap_or_else(|_| path.to_path_buf())
}

/// Images d'un dossier (hors `exclude`, le dossier de destination s'il se trouve à l'intérieur) ; renvoie aussi si la liste a été tronquée.
pub fn candidates(folder: &Path, recursive: bool, exclude: Option<&Path>) -> (Vec<PathBuf>, bool) {
    let mut found: Vec<PathBuf> = Vec::new();
    let mut truncated = false;
    let skip = exclude.map(canonical);
    let mut keep = |path: &Path| {
        if !has_image_extension(path) || skip.as_ref().is_some_and(|s| canonical(path).starts_with(s)) {
            return;
        }
        if found.len() < MAX_FILES {
            found.push(path.to_path_buf());
        } else {
            truncated = true;
        }
    };
    if recursive {
        let stats = walk_files(folder, &Limits::default(), |path, _, _| keep(path), |_| {});
        truncated |= stats.truncated;
    } else if let Ok(entries) = std::fs::read_dir(folder) {
        for entry in entries.flatten() {
            let path = entry.path();
            if std::fs::symlink_metadata(&path).is_ok_and(|m| m.is_file() && !is_link(&m)) {
                keep(&path);
            }
        }
    }
    found.sort();
    (found, truncated)
}

/// Dossier de destination par défaut pour un dossier entier : à côté de lui, `« <nom> (traité) »`.
pub fn default_destination(folder: &Path) -> PathBuf {
    let suffix = tr(" (traité)", " (processed)");
    match folder.file_name() {
        Some(name) => folder.with_file_name(format!("{}{suffix}", name.to_string_lossy())),
        None => folder.join(tr("Images traitées", "Processed images")),
    }
}

/// Chemin de la copie de `path` : dans `destination` (en gardant les sous-dossiers par rapport à `base`), ou à côté de l'original avec
/// « (traité) » dans le nom. Un nom déjà pris n'est jamais réutilisé.
pub fn output_path(path: &Path, base: &Path, destination: Option<&Path>, out: Out) -> PathBuf {
    let stem = path.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_else(|| "image".into());
    let ext = out.kind().extension();
    let source_dir = path.parent().unwrap_or_else(|| Path::new("."));
    let Some(destination) = destination else {
        return free_name(source_dir, &stem, ext, tr(" (traité)", " (processed)"));
    };
    let relative = source_dir.strip_prefix(base).unwrap_or_else(|_| Path::new(""));
    let dir = destination.join(relative);
    // Même dossier que l'original : on distingue la copie par son nom.
    let same_folder = canonical(&dir) == canonical(source_dir);
    free_name(&dir, &stem, ext, if same_folder { tr(" (traité)", " (processed)") } else { "" })
}
