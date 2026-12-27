//! « Images en lot » : réduire, convertir (JPEG, PNG, WebP) et alléger des photos et images par dossier entier. Un aperçu chiffré (tailles
//! mesurées sur quelques images, puis estimées) précède toute écriture ; les originaux ne sont jamais modifiés, rien n'est remplacé, et
//! chaque copie est relue pour vérifier qu'elle correspond à ce qui était prévu.

mod codec;
mod convert;
mod plan;
mod preview;
mod view;
#[cfg(test)]
mod tests;

use std::path::{Path, PathBuf};

use multitool_core::i18n::tr;
use multitool_core::tf;
use multitool_core::{Field, Input, Output, ProgressUpdate, Utility, UtilityError, UtilityInfo};
use plan::Settings;
use serde::{Deserialize, Serialize};
use serde_json::json;

pub fn register(registry: &mut multitool_core::Registry) {
    registry.register(Box::new(ImageBatch));
}

pub struct ImageBatch;

/// Ce que l'aperçu transmet au clic : les images examinées (seules celles-là peuvent être traitées) et les réglages.
#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct Context {
    /// Dossier de départ (ou dossier de l'image choisie) : sert à garder l'arborescence dans le dossier de destination.
    pub base: String,
    /// Vide : à côté des originaux.
    pub destination: String,
    pub settings: Settings,
    pub files: Vec<String>,
}

impl Utility for ImageBatch {
    fn info(&self) -> UtilityInfo {
        UtilityInfo::new(
            "image_batch",
            tr("Images en lot", "Batch images"),
            tr(
                "Réduit, convertit (JPEG, PNG, WebP) et allège des photos, une par une ou par dossier entier. Montre d'abord ce que chaque image deviendrait, tailles chiffrées ; les originaux ne sont jamais modifiés.",
                "Resizes, converts (JPEG, PNG, WebP) and lightens photos, one by one or a whole folder. Shows first what each image would become, with sizes; originals are never modified.",
            ),
            tr("Fichiers", "Files"),
        )
        .order(100)
    }

    fn fields(&self) -> Vec<Field> {
        vec![
            Field::file("file", tr("Image à traiter", "Image to process")).optional(),
            // Pas de dossier proposé d'office : on ne traite pas « Téléchargements » par inadvertance.
            Field::folder("folder", tr("Ou un dossier entier", "Or a whole folder")).default_value(json!("")).optional(),
            Field::checkbox("recursive", tr("Dossier : inclure les sous-dossiers", "Folder: include subfolders")).default_value(json!(true)),
            Field::folder("destination", tr("Copies : dossier où les écrire (sinon à côté du dossier, dans « <nom> (traité) » ; à côté de l'image, avec « (traité) » dans le nom)", "Copies: folder to write them to (otherwise next to the folder, in “<name> (processed)”; next to the image, with “(processed)” in the name)")).default_value(json!("")).optional(),
            Field::select(
                "output_format",
                tr("Format des copies", "Format of the copies"),
                &[
                    ("keep", tr("Garder le format (GIF et BMP deviennent des PNG)", "Keep the format (GIF and BMP become PNG)")),
                    ("jpeg", tr("JPEG (photos : léger, avec une petite perte)", "JPEG (photos: light, with a small loss)")),
                    ("png", tr("PNG (sans perte, gère la transparence)", "PNG (lossless, supports transparency)")),
                    ("webp", tr("WebP sans perte", "Lossless WebP")),
                ],
            )
            .default_value(json!("keep")),
            Field::number("quality", tr("Qualité des JPEG (1 à 100 ; 80 convient à l'écran, 90 et plus pour garder le maximum de détails)", "JPEG quality (1 to 100; 80 suits the screen, 90 and above keeps the most detail)")).range(1.0, 100.0).default_value(json!(80)),
            Field::select(
                "resize",
                tr("Taille", "Size"),
                &[
                    ("none", tr("Ne pas changer les dimensions", "Do not change the dimensions")),
                    ("fit", tr("Réduire pour tenir dans une taille maximale (jamais agrandi)", "Reduce to fit within a maximum size (never enlarged)")),
                    ("percent", tr("Réduire à un pourcentage", "Reduce to a percentage")),
                ],
            )
            .default_value(json!("none")),
            Field::number("width", tr("Taille maximale : largeur en pixels (vide : pas de limite)", "Maximum size: width in pixels (empty: no limit)")).range(0.0, 65535.0).default_value(json!(1920)).optional(),
            Field::number("height", tr("Taille maximale : hauteur en pixels (vide : pas de limite)", "Maximum size: height in pixels (empty: no limit)")).range(0.0, 65535.0).optional(),
            Field::number("percent", tr("Pourcentage (1 à 100)", "Percentage (1 to 100)")).range(1.0, 100.0).default_value(json!(50)).optional(),
        ]
    }

    fn run(&self, input: &Input) -> Result<Output, UtilityError> {
        self.run_with_progress(input, &|_| {})
    }

    fn run_with_progress(&self, input: &Input, progress: &dyn Fn(ProgressUpdate)) -> Result<Output, UtilityError> {
        let settings = Settings::from_input(input)?;
        let target = targets(input)?;
        let mut examined = Vec::with_capacity(target.paths.len());
        for (i, path) in target.paths.iter().enumerate() {
            progress(ProgressUpdate::new(0.5 * i as f64 / target.paths.len().max(1) as f64, tf!("Lecture de {}", "Reading {}", view::display_name(path, &target.base))));
            examined.push(plan::examine(path));
        }
        let context = Context {
            base: target.base.to_string_lossy().into_owned(),
            destination: target.destination.as_ref().map(|d| d.to_string_lossy().into_owned()).unwrap_or_default(),
            settings,
            files: target.paths.iter().map(|p| p.to_string_lossy().into_owned()).collect(),
        };
        Ok(view::preview(examined, &context, target.truncated, progress))
    }

    fn result_action(&self, action: &str, keys: &[String], context: &str, _input: &Input, progress: &dyn Fn(ProgressUpdate)) -> Result<Output, UtilityError> {
        if keys.is_empty() {
            return Err(bad(tr("Cochez au moins une image.", "Tick at least one image.")));
        }
        let context: Context = serde_json::from_str(context).map_err(|_| UtilityError::Failed(tr("Le contexte est perdu : relancez l'aperçu.", "The context is lost: run the preview again.").into()))?;
        // Seules les images de l'aperçu peuvent être traitées.
        if let Some(stranger) = keys.iter().find(|k| !context.files.contains(k)) {
            return Err(bad(tf!("« {stranger} » ne fait pas partie des images de l'aperçu.", "“{stranger}” is not one of the images of the preview.")));
        }
        match action {
            "convert" => view::convert(keys, &context, progress),
            other => Err(UtilityError::NotFound(tf!("action « {other} »", "action “{other}”"))),
        }
    }
}

pub(crate) fn bad(message: impl Into<String>) -> UtilityError {
    UtilityError::InvalidInput(message.into())
}

fn text(input: &Input, id: &str) -> String {
    input.string(id).trim().trim_matches('"').to_string()
}

struct Target {
    paths: Vec<PathBuf>,
    base: PathBuf,
    /// `None` : à côté des originaux.
    destination: Option<PathBuf>,
    truncated: bool,
}

/// Images à examiner, dossier de départ et dossier de destination.
fn targets(input: &Input) -> Result<Target, UtilityError> {
    let (file, folder, destination) = (text(input, "file"), text(input, "folder"), text(input, "destination"));
    if !destination.is_empty() && Path::new(&destination).is_file() {
        return Err(bad(tr("Le dossier de destination est un fichier.", "The destination folder is a file.")));
    }
    match (file.is_empty(), folder.is_empty()) {
        (true, true) => Err(bad(tr("Choisissez une image ou un dossier.", "Choose an image or a folder."))),
        (false, false) => Err(bad(tr("Indiquez une image ou un dossier, pas les deux.", "Give an image or a folder, not both."))),
        (false, true) => {
            let path = PathBuf::from(&file);
            if !path.is_file() {
                return Err(bad(tf!("« {file} » n'est pas un fichier.", "“{file}” is not a file.")));
            }
            let base = path.parent().map(Path::to_path_buf).unwrap_or_default();
            Ok(Target { paths: vec![path], base, destination: (!destination.is_empty()).then(|| PathBuf::from(destination)), truncated: false })
        }
        (true, false) => {
            let root = PathBuf::from(&folder);
            if !root.is_dir() {
                return Err(bad(tf!("« {folder} » n'est pas un dossier.", "“{folder}” is not a folder.")));
            }
            let destination = if destination.is_empty() { plan::default_destination(&root) } else { PathBuf::from(destination) };
            let (paths, truncated) = plan::candidates(&root, input.bool("recursive"), Some(&destination));
            if paths.is_empty() {
                return Err(bad(tr("Aucune image dans ce dossier (JPEG, PNG, GIF, BMP, WebP).", "No image in this folder (JPEG, PNG, GIF, BMP, WebP).")));
            }
            Ok(Target { paths, base: root, destination: Some(destination), truncated })
        }
    }
}
