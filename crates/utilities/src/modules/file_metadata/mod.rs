//! « Métadonnées des fichiers » : voir ce que cachent les photos (JPEG, PNG, WebP), les PDF et les documents Office ou
//! LibreOffice (auteur, logiciel, dates, position GPS, miniature…), puis en créer une copie nettoyée. L'original n'est
//! jamais modifié, rien n'est jamais remplacé, et chaque copie est relue pour vérifier qu'elle est bien propre.

mod cleaning;
mod images;
mod jpeg;
mod model;
mod office;
mod pdf;
mod png;
mod scan;
mod tiff;
mod webp;
mod xmlflat;
mod xmp;
#[cfg(test)]
mod tests;

use std::path::{Path, PathBuf};

use model::{Kind, Report};
use multitool_core::i18n::tr;
use multitool_core::tf;
use multitool_core::{format_size, Field, Grid, Input, Output, ProgressUpdate, ResultAction, Selection, Utility, UtilityError, UtilityInfo};
use scan::{Examined, Outcome};
use serde::{Deserialize, Serialize};
use serde_json::json;

pub fn register(registry: &mut multitool_core::Registry) {
    registry.register(Box::new(FileMetadata));
}

pub struct FileMetadata;

/// Orientation (1 à 8) enregistrée dans un bloc TIFF/EXIF ; utilisée par « Images en lot » pour redresser les photos.
pub(crate) fn exif_orientation(tiff_block: &[u8]) -> Option<u16> {
    tiff::parse(tiff_block).ok()?.orientation
}

/// Nombre maximal de lignes de détail affichées.
const MAX_DETAIL_ROWS: usize = 5000;

/// Ce que l'aperçu transmet au clic : les fichiers examinés (seuls ceux-là peuvent être nettoyés) et les réglages.
#[derive(Debug, Serialize, Deserialize)]
struct Context {
    /// Dossier de départ (ou dossier du fichier choisi) : sert à garder l'arborescence dans le dossier de destination.
    base: String,
    destination: String,
    keep_orientation: bool,
    files: Vec<String>,
}

impl Utility for FileMetadata {
    fn info(&self) -> UtilityInfo {
        UtilityInfo::new(
            "file_metadata",
            tr("Métadonnées des fichiers", "File metadata"),
            tr(
                "Montre ce que cachent vos photos (JPEG, PNG, WebP), PDF et documents Office ou LibreOffice : auteur, logiciel, dates, position GPS, miniature. Crée une copie nettoyée et vérifiée ; l'original n'est jamais modifié.",
                "Shows what your photos (JPEG, PNG, WebP), PDFs and Office or LibreOffice documents hide: author, software, dates, GPS position, thumbnail. Creates a cleaned and verified copy; the original is never modified.",
            ),
            tr("Fichiers", "Files"),
        )
        .order(90)
    }

    fn fields(&self) -> Vec<Field> {
        vec![
            Field::file("file", tr("Fichier à examiner", "File to examine")).optional(),
            // Pas de dossier proposé d'office : on n'examine pas « Téléchargements » par inadvertance.
            Field::folder("folder", tr("Ou un dossier entier", "Or a whole folder")).default_value(json!("")).optional(),
            Field::checkbox("recursive", tr("Dossier : inclure les sous-dossiers", "Folder: include subfolders")).default_value(json!(true)),
            Field::folder("destination", tr("Copies nettoyées : dossier où les écrire (sinon à côté de l'original, avec « (nettoyé) » dans le nom)", "Cleaned copies: folder to write them to (otherwise next to the original, with “(cleaned)” in the name)")).default_value(json!("")).optional(),
            Field::checkbox("keep_orientation", tr("Photos : garder l'orientation (sinon une photo prise en portrait peut s'afficher couchée)", "Photos: keep the orientation (otherwise a portrait photo may show up sideways)")).default_value(json!(true)),
        ]
    }

    fn run(&self, input: &Input) -> Result<Output, UtilityError> {
        self.run_with_progress(input, &|_| {})
    }

    fn run_with_progress(&self, input: &Input, progress: &dyn Fn(ProgressUpdate)) -> Result<Output, UtilityError> {
        let (paths, base, single, truncated) = targets(input)?;
        let mut examined = Vec::with_capacity(paths.len());
        for (i, path) in paths.iter().enumerate() {
            progress(ProgressUpdate::new(i as f64 / paths.len().max(1) as f64, tf!("Lecture de {}", "Reading {}", display_name(path, &base))));
            examined.push(scan::examine(path));
        }
        let context = Context {
            base: base.to_string_lossy().into_owned(),
            destination: text(input, "destination"),
            keep_orientation: input.bool("keep_orientation"),
            files: paths.iter().map(|p| p.to_string_lossy().into_owned()).collect(),
        };
        if single {
            single_view(&examined[0], &context)
        } else {
            Ok(list_view(&examined, &context, truncated))
        }
    }

    fn result_action(&self, action: &str, keys: &[String], context: &str, _input: &Input, progress: &dyn Fn(ProgressUpdate)) -> Result<Output, UtilityError> {
        if keys.is_empty() {
            return Err(bad(tr("Cochez au moins un fichier.", "Tick at least one file.")));
        }
        let context: Context = serde_json::from_str(context).map_err(|_| UtilityError::Failed(tr("Le contexte est perdu : relancez l'examen.", "The context is lost: run the examination again.").into()))?;
        // Seuls les fichiers examinés peuvent être traités.
        if let Some(stranger) = keys.iter().find(|k| !context.files.contains(k)) {
            return Err(bad(tf!("« {stranger} » ne fait pas partie des fichiers examinés.", "“{stranger}” is not one of the examined files.")));
        }
        match action {
            "details" => Ok(details(keys, &context)),
            "clean" => clean(keys, &context, progress),
            other => Err(UtilityError::NotFound(tf!("action « {other} »", "action “{other}”"))),
        }
    }
}

fn bad(message: impl Into<String>) -> UtilityError {
    UtilityError::InvalidInput(message.into())
}

fn text(input: &Input, id: &str) -> String {
    input.string(id).trim().trim_matches('"').to_string()
}

/// Fichiers à examiner, dossier de départ, vrai pour un fichier unique, liste tronquée.
fn targets(input: &Input) -> Result<(Vec<PathBuf>, PathBuf, bool, bool), UtilityError> {
    let (file, folder) = (text(input, "file"), text(input, "folder"));
    match (file.is_empty(), folder.is_empty()) {
        (true, true) => Err(bad(tr("Choisissez un fichier ou un dossier.", "Choose a file or a folder."))),
        (false, false) => Err(bad(tr("Indiquez un fichier ou un dossier, pas les deux.", "Give a file or a folder, not both."))),
        (false, true) => {
            let path = PathBuf::from(&file);
            if !path.is_file() {
                return Err(bad(tf!("« {file} » n'est pas un fichier.", "“{file}” is not a file.")));
            }
            let base = path.parent().map(Path::to_path_buf).unwrap_or_default();
            Ok((vec![path], base, true, false))
        }
        (true, false) => {
            let root = PathBuf::from(&folder);
            if !root.is_dir() {
                return Err(bad(tf!("« {folder} » n'est pas un dossier.", "“{folder}” is not a folder.")));
            }
            let (paths, truncated) = scan::candidates(&root, input.bool("recursive"));
            if paths.is_empty() {
                return Err(bad(tr("Aucun fichier pris en charge dans ce dossier (JPEG, PNG, WebP, PDF, Office, LibreOffice).", "No supported file in this folder (JPEG, PNG, WebP, PDF, Office, LibreOffice).")));
            }
            Ok((paths, root, false, truncated))
        }
    }
}

fn display_name(path: &Path, base: &Path) -> String {
    path.strip_prefix(base).unwrap_or(path).to_string_lossy().into_owned()
}

// ---------------------------------------------------------------------------------------------------------------------------
// Vues

fn verdict(report: &Report) -> String {
    if report.is_clean() {
        return tr("Rien à retirer : aucune information personnelle repérable dans ce fichier (parmi celles que Multitool sait lire).", "Nothing to remove: no personal information found in this file (among what Multitool can read).").into();
    }
    if report.has(Kind::Location) {
        return tf!("ATTENTION : ce fichier révèle un lieu (position GPS ou adresse). Il contient des informations sur : {}.", "WARNING: this file reveals a place (GPS position or address). It contains information about: {}.", report.summary());
    }
    tf!("Ce fichier contient des informations sur : {}.", "This file contains information about: {}.", report.summary())
}

fn type_label(examined: &Examined) -> String {
    match &examined.outcome {
        Outcome::Read(report) => report.format.map(|f| f.label().to_string()).unwrap_or_default(),
        _ => "–".into(),
    }
}

/// Texte de la colonne « Contient » et de la colonne « Remarque » d'un fichier.
fn contains_and_remark(examined: &Examined) -> (String, String) {
    match &examined.outcome {
        Outcome::Read(report) => {
            let remark = match &report.blocked {
                Some(reason) => tf!("impossible à nettoyer ici : {reason}", "cannot be cleaned here: {reason}"),
                None if report.is_clean() => tr("rien à retirer", "nothing to remove").to_string(),
                None => tf!("{} information(s)", "{} piece(s) of information", report.items.len()),
            };
            (report.summary(), remark)
        }
        Outcome::Unsupported(hint) => ("–".into(), hint.clone()),
        Outcome::Failed(e) => ("–".into(), tf!("illisible : {e}", "unreadable: {e}")),
    }
}

fn can_clean(examined: &Examined) -> bool {
    examined.report().is_some_and(|r| !r.is_clean() && r.blocked.is_none())
}

fn clean_action(count_hint: &str) -> ResultAction {
    ResultAction::new("clean", tr("Créer des copies nettoyées", "Create cleaned copies"))
        .selecting(1, None)
        .confirm(&tf!("Créer {{n}} copie(s) nettoyée(s) {count_hint} ? Les originaux ne sont pas modifiés, rien n'est remplacé.", "Create {{n}} cleaned cop(y/ies) {count_hint}? The originals are not modified, nothing is replaced."))
}

fn where_text(context: &Context) -> String {
    if context.destination.is_empty() {
        tr("à côté des originaux", "next to the originals").to_string()
    } else {
        tf!("dans « {} »", "in “{}”", context.destination)
    }
}

fn single_view(examined: &Examined, context: &Context) -> Result<Output, UtilityError> {
    let name = examined.path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let report = match &examined.outcome {
        Outcome::Read(report) => report,
        Outcome::Unsupported(hint) => {
            let rows = vec![(tr("Verdict", "Verdict").to_string(), tf!("Fichier non pris en charge : {hint}", "Unsupported file: {hint}")), (tr("Fichier", "File").to_string(), name)];
            return Ok(Output::table(rows));
        }
        Outcome::Failed(e) => return Err(UtilityError::Failed(e.clone())),
    };
    let mut rows = vec![
        (tr("Verdict", "Verdict").to_string(), verdict(report)),
        (tr("Fichier", "File").to_string(), name),
        (tr("Type", "Type").to_string(), type_label(examined)),
        (tr("Taille", "Size").to_string(), format_size(examined.size)),
        (tr("Informations trouvées", "Information found").to_string(), report.items.len().to_string()),
    ];
    if !report.kept.is_empty() {
        rows.push((tr("Conservé dans la copie nettoyée", "Kept in the cleaned copy").to_string(), report.kept.join(" ; ")));
    }
    if !report.left_alone.is_empty() {
        rows.push((tr("Jamais touché par cet outil", "Never touched by this tool").to_string(), report.left_alone.join(" ; ")));
    }
    for caution in &report.cautions {
        rows.push((tr("Attention", "Caution").to_string(), caution.clone()));
    }
    if let Some(reason) = &report.blocked {
        rows.push((tr("Nettoyage impossible", "Cleaning impossible").to_string(), reason.clone()));
    }
    let mut grid = Grid::new(&[tr("Groupe", "Group"), tr("Information", "Information"), tr("Valeur", "Value"), tr("Nature", "Nature")]);
    for item in report.items.iter().take(MAX_DETAIL_ROWS) {
        grid.push(vec![item.group.clone(), item.name.clone(), item.value.clone(), item.kind.label().to_string()]);
    }
    let mut output = Output::table(rows);
    if !report.items.is_empty() {
        output = output.with_grid(grid);
    }
    let mut selection = Selection::new(tr("Copie nettoyée", "Cleaned copy"), &[tr("Fichier", "File"), tr("Contient", "Contains")]);
    selection.empty_message = tr("Rien à nettoyer dans ce fichier.", "Nothing to clean in this file.").into();
    if can_clean(examined) {
        selection.push(examined.path.to_string_lossy().into_owned(), vec![examined.path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default(), report.summary()], true);
        selection.context = serde_json::to_string(context).unwrap_or_default();
        selection.actions = vec![clean_action(&where_text(context))];
        output = output.with_selection(selection);
    }
    Ok(output.with_text(tr("Rien n'a été modifié : ce n'est qu'une lecture. La copie nettoyée n'est créée qu'au clic sur le bouton, à côté de l'original, sans jamais rien remplacer.", "Nothing was modified: this is only a reading. The cleaned copy is only created when you click the button, next to the original, without ever replacing anything.")))
}

fn list_view(all: &[Examined], context: &Context, truncated: bool) -> Output {
    let base = Path::new(&context.base);
    let with_info = all.iter().filter(|e| e.report().is_some_and(|r| !r.is_clean())).count();
    let with_place = all.iter().filter(|e| e.report().is_some_and(|r| r.has(Kind::Location))).count();
    let unreadable = all.iter().filter(|e| e.report().is_none()).count();
    let blocked = all.iter().filter(|e| e.report().is_some_and(|r| r.blocked.is_some())).count();
    let verdict = if with_place > 0 {
        tf!("ATTENTION : {with_place} fichier(s) révèlent un lieu (position GPS ou adresse) ; {with_info} fichier(s) sur {} contiennent des informations.", "WARNING: {with_place} file(s) reveal a place (GPS position or address); {with_info} file(s) out of {} contain information.", all.len())
    } else if with_info > 0 {
        tf!("{with_info} fichier(s) sur {} contiennent des informations (auteur, appareil, dates…).", "{with_info} file(s) out of {} contain information (author, device, dates…).", all.len())
    } else {
        tr("Rien à retirer : aucune information personnelle repérable dans ces fichiers (parmi celles que Multitool sait lire).", "Nothing to remove: no personal information found in these files (among what Multitool can read).").to_string()
    };
    let mut rows = vec![
        (tr("Verdict", "Verdict").to_string(), verdict),
        (tr("Dossier", "Folder").to_string(), context.base.clone()),
        (tr("Fichiers examinés", "Files examined").to_string(), all.len().to_string()),
        (tr("Avec des informations", "With information").to_string(), with_info.to_string()),
        (tr("Dont avec une position", "Of which with a position").to_string(), with_place.to_string()),
    ];
    if unreadable > 0 {
        rows.push((tr("Illisibles ou non pris en charge", "Unreadable or unsupported").to_string(), unreadable.to_string()));
    }
    if blocked > 0 {
        rows.push((tr("Impossibles à nettoyer ici", "Cannot be cleaned here").to_string(), blocked.to_string()));
    }
    let mut selection = Selection::new(tr("Fichiers examinés", "Examined files"), &[tr("Fichier", "File"), tr("Type", "Type"), tr("Contient", "Contains"), tr("Remarque", "Remark")]);
    selection.empty_message = tr("Aucun fichier.", "No file.").into();
    for examined in all {
        let (contains, remark) = contains_and_remark(examined);
        selection.push(examined.path.to_string_lossy().into_owned(), vec![display_name(&examined.path, base), type_label(examined), contains, remark], can_clean(examined));
    }
    selection.context = serde_json::to_string(context).unwrap_or_default();
    selection.actions = vec![
        ResultAction::new("details", tr("Voir le détail des fichiers cochés", "See the details of the ticked files")).selecting(1, Some(50)),
        clean_action(&where_text(context)),
    ];
    let mut note = String::new();
    if truncated {
        note.push_str(&tf!("Seuls les {} premiers fichiers sont examinés : choisissez un sous-dossier pour voir les autres.\n", "Only the first {} files are examined: pick a subfolder to see the others.\n", scan::MAX_FILES));
    }
    note.push_str(tr("Rien n'a été modifié : ce n'est qu'une lecture. Les fichiers sans information, illisibles ou impossibles à nettoyer sont décochés.", "Nothing was modified: this is only a reading. Files without information, unreadable ones and ones that cannot be cleaned are unticked."));
    Output::table(rows).with_selection(selection).with_text(note)
}

fn details(keys: &[String], context: &Context) -> Output {
    let base = Path::new(&context.base);
    let mut grid = Grid::new(&[tr("Fichier", "File"), tr("Groupe", "Group"), tr("Information", "Information"), tr("Valeur", "Value"), tr("Nature", "Nature")]);
    let mut shown = 0;
    for key in keys {
        let examined = scan::examine(Path::new(key));
        let name = display_name(&examined.path, base);
        match &examined.outcome {
            Outcome::Read(report) if report.items.is_empty() => grid.push(vec![name, String::new(), tr("rien à retirer", "nothing to remove").into(), String::new(), String::new()]),
            Outcome::Read(report) => {
                for item in report.items.iter().take(MAX_DETAIL_ROWS.saturating_sub(shown)) {
                    grid.push(vec![name.clone(), item.group.clone(), item.name.clone(), item.value.clone(), item.kind.label().to_string()]);
                    shown += 1;
                }
            }
            Outcome::Unsupported(hint) => grid.push(vec![name, String::new(), hint.clone(), String::new(), String::new()]),
            Outcome::Failed(e) => grid.push(vec![name, String::new(), tf!("illisible : {e}", "unreadable: {e}"), String::new(), String::new()]),
        }
    }
    Output::table(vec![(tr("Fichiers détaillés", "Files detailed").to_string(), keys.len().to_string())]).with_grid(grid)
}

// ---------------------------------------------------------------------------------------------------------------------------
// Nettoyage

fn destination_for(path: &Path, context: &Context) -> PathBuf {
    let stem = path.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
    let ext = path.extension().map(|e| e.to_string_lossy().into_owned()).unwrap_or_default();
    if context.destination.is_empty() {
        let dir = path.parent().unwrap_or_else(|| Path::new("."));
        return cleaning::free_name(dir, &stem, &ext, tr(" (nettoyé)", " (cleaned)"));
    }
    let relative = path.parent().and_then(|p| p.strip_prefix(&context.base).ok()).unwrap_or_else(|| Path::new(""));
    cleaning::free_name(&Path::new(&context.destination).join(relative), &stem, &ext, "")
}

fn clean(keys: &[String], context: &Context, progress: &dyn Fn(ProgressUpdate)) -> Result<Output, UtilityError> {
    if !context.destination.is_empty() && Path::new(&context.destination).is_file() {
        return Err(bad(tr("Le dossier de destination est un fichier.", "The destination folder is a file.")));
    }
    let base = Path::new(&context.base);
    let mut grid = Grid::new(&[tr("Fichier", "File"), tr("Copie", "Copy"), tr("Retiré", "Removed"), tr("Vérification", "Check")]);
    let (mut done, mut failed, mut removed) = (0usize, 0usize, 0usize);
    for (i, key) in keys.iter().enumerate() {
        let path = Path::new(key);
        let name = display_name(path, base);
        progress(ProgressUpdate::new(i as f64 / keys.len() as f64, tf!("Nettoyage de {name}", "Cleaning {name}")));
        let dest = destination_for(path, context);
        match cleaning::clean_file(path, &dest, context.keep_orientation) {
            Ok(cleaned) => {
                done += 1;
                removed += cleaned.removed;
                grid.push(vec![name, cleaned.output.to_string_lossy().into_owned(), tf!("{} information(s)", "{} piece(s) of information", cleaned.removed), cleaned.verified]);
            }
            Err(e) => {
                failed += 1;
                grid.push(vec![name, "–".into(), "–".into(), tf!("ÉCHEC : {e}", "FAILED: {e}")]);
            }
        }
    }
    let rows = vec![
        (tr("Copies nettoyées créées", "Cleaned copies created").to_string(), done.to_string()),
        (tr("Échecs", "Failures").to_string(), failed.to_string()),
        (tr("Informations retirées", "Information removed").to_string(), removed.to_string()),
        (tr("Originaux", "Originals").to_string(), tr("intacts", "untouched").to_string()),
    ];
    let text = tr("Chaque copie a été relue : elle ne contient plus aucune information repérable. Une copie qui n'aurait pas passé cette vérification a été supprimée et figure ici comme échec.", "Each copy was re-read: it no longer holds any detectable information. A copy that failed this check was deleted and is listed here as a failure.");
    Ok(Output::table(rows).with_grid(grid).with_text(text))
}
