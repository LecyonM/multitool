//! « Archives zip » : voir le contenu d'une archive .zip, l'extraire sans risque, ou en créer une à partir d'un dossier.
//! L'extraction refuse les chemins piégés (« zip-slip »), ne recrée jamais de lien symbolique, ne remplace rien sans demande,
//! vérifie les tailles annoncées et l'espace libre. On voit toujours un aperçu avant d'écrire quoi que ce soit.

mod archive;
mod create;
#[cfg(test)]
mod tests;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use archive::{EntryInfo, Inspection, Problem, Wanted};
use multitool_core::i18n::tr;
use multitool_core::tf;
use multitool_core::{format_size, Field, Grid, Input, Output, ProgressUpdate, ResultAction, Selection, Utility, UtilityError, UtilityInfo};
use serde::{Deserialize, Serialize};
use serde_json::json;

pub fn register(registry: &mut multitool_core::Registry) {
    registry.register(Box::new(ZipTool));
}

pub struct ZipTool;

/// Nombre maximal de lignes d'un tableau (au-delà, les lignes d'extraction sont regroupées par dossier).
const MAX_ROWS: usize = 5000;
/// Nombre maximal de lignes de « non extraits » détaillées dans un résultat.
const MAX_SKIPPED_SHOWN: usize = 200;

fn modes() -> [(&'static str, &'static str); 3] {
    [
        ("list", tr("Voir le contenu d'une archive", "See the content of an archive")),
        ("extract", tr("Extraire une archive", "Extract an archive")),
        ("create", tr("Créer une archive à partir d'un dossier", "Create an archive from a folder")),
    ]
}

fn levels() -> [(&'static str, &'static str); 4] {
    [
        ("normal", tr("Normale (bon compromis)", "Normal (good compromise)")),
        ("fast", tr("Rapide (archive un peu plus grosse)", "Fast (slightly bigger archive)")),
        ("best", tr("Maximale (plus lente)", "Maximum (slower)")),
        ("store", tr("Aucune compression (rangement seul)", "No compression (storage only)")),
    ]
}

impl Utility for ZipTool {
    fn info(&self) -> UtilityInfo {
        UtilityInfo::new(
            "zip_archive",
            tr("Archives zip", "Zip archives"),
            tr(
                "Voit le contenu d'une archive .zip, l'extrait en sécurité (chemins piégés, liens et fausses tailles refusés, rien n'est écrasé) ou crée une archive à partir d'un dossier, toujours après un aperçu.",
                "Shows the content of a .zip archive, extracts it safely (trapped paths, links and false sizes refused, nothing is overwritten) or creates an archive from a folder, always after a preview.",
            ),
            tr("Fichiers", "Files"),
        )
        .order(70)
    }

    fn fields(&self) -> Vec<Field> {
        vec![
            Field::select("mode", tr("Que voulez-vous faire ?", "What do you want to do?"), &modes()).default_value(json!("list")),
            Field::file("archive", tr("Archive .zip (pour la voir ou l'extraire)", ".zip archive (to see or extract it)")).optional(),
            // Pas de dossier proposé d'office : on ne doit jamais compresser « Téléchargements » par inadvertance.
            Field::folder("folder", tr("Dossier à compresser (pour créer une archive)", "Folder to compress (to create an archive)")).default_value(json!("")).optional(),
            Field::folder("destination", tr("Dossier de destination (où extraire, ou où écrire l'archive créée)", "Destination folder (where to extract, or where to write the new archive)")).optional(),
            Field::checkbox("subfolder", tr("Extraire dans un sous-dossier au nom de l'archive", "Extract into a subfolder named after the archive")).default_value(json!(true)),
            Field::checkbox("overwrite", tr("Extraire : remplacer les fichiers qui existent déjà (sinon ils sont laissés tels quels)", "Extract: replace files that already exist (otherwise they are left as they are)")),
            Field::select("level", tr("Créer : compression", "Create: compression"), &levels()).default_value(json!("normal")),
            Field::text("name", tr("Créer : nom de l'archive (sans .zip)", "Create: archive name (without .zip)")).placeholder(tr("par défaut : le nom du dossier", "default: the folder name")).optional(),
            Field::checkbox("hidden", tr("Créer : inclure les fichiers et dossiers cachés (nom commençant par un point)", "Create: include hidden files and folders (name starting with a dot)")).default_value(json!(true)),
        ]
    }

    fn run(&self, input: &Input) -> Result<Output, UtilityError> {
        self.run_with_progress(input, &|_| {})
    }

    fn run_with_progress(&self, input: &Input, progress: &dyn Fn(ProgressUpdate)) -> Result<Output, UtilityError> {
        match input.string("mode").as_str() {
            "list" => list(input),
            "extract" => extract_preview(input),
            "create" => create_preview(input, progress),
            other => Err(UtilityError::InvalidInput(tf!("Mode inconnu : {other}", "Unknown mode: {other}"))),
        }
    }

    fn result_action(&self, action: &str, keys: &[String], context: &str, _input: &Input, progress: &dyn Fn(ProgressUpdate)) -> Result<Output, UtilityError> {
        if keys.is_empty() {
            return Err(UtilityError::InvalidInput(tr("Cochez au moins un élément.", "Tick at least one item.").into()));
        }
        let lost = |_| UtilityError::Failed(tr("Le contexte est perdu : relancez l'aperçu.", "The context is lost: run the preview again.").into());
        match action {
            "extract" => extract_apply(&serde_json::from_str(context).map_err(lost)?, keys, progress),
            "create" => create_apply(&serde_json::from_str(context).map_err(lost)?, keys, progress),
            other => Err(UtilityError::NotFound(tf!("action « {other} »", "action “{other}”"))),
        }
    }
}

fn bad(message: impl Into<String>) -> UtilityError {
    UtilityError::InvalidInput(message.into())
}

/// Champ de chemin : le texte sans espaces ni guillemets autour.
fn path_field(input: &Input, id: &str) -> String {
    input.string(id).trim().trim_matches('"').to_string()
}

fn archive_path(input: &Input) -> Result<PathBuf, UtilityError> {
    let text = path_field(input, "archive");
    if text.is_empty() {
        return Err(bad(tr("Choisissez l'archive .zip.", "Choose the .zip archive.")));
    }
    Ok(PathBuf::from(text))
}

fn destination(input: &Input) -> Result<PathBuf, UtilityError> {
    let text = path_field(input, "destination");
    if text.is_empty() {
        return Err(bad(tr("Choisissez le dossier de destination.", "Choose the destination folder.")));
    }
    Ok(PathBuf::from(text))
}

fn percent(part: u64, whole: u64) -> String {
    if whole == 0 {
        return "–".into();
    }
    format!("{} %", (part as f64 * 100.0 / whole as f64).round() as u64)
}

// ---------------------------------------------------------------------------------------------------------------------------
// Voir le contenu

fn count_problems(inspection: &Inspection) -> (usize, usize) {
    let traps = inspection.entries.iter().filter(|e| e.problem.is_some_and(Problem::is_trap)).count();
    let others = inspection.entries.iter().filter(|e| e.problem.is_some_and(|p| !p.is_trap())).count();
    (traps, others)
}

/// Lignes de synthèse communes à « voir » et « extraire ».
fn summary_rows(inspection: &Inspection) -> Vec<(String, String)> {
    let files = inspection.entries.iter().filter(|e| !e.dir).count();
    let dirs = inspection.entries.len() - files;
    let size: u64 = inspection.entries.iter().map(|e| e.size).sum();
    let (traps, others) = count_problems(inspection);
    let mut rows = vec![
        (tr("Éléments", "Items").to_string(), tf!("{n} ({files} fichier(s), {dirs} dossier(s))", "{n} ({files} file(s), {dirs} folder(s))", n = inspection.entries.len())),
        (tr("Taille une fois extraite", "Size once extracted").to_string(), format_size(size)),
        (tr("Taille de l'archive", "Archive size").to_string(), tf!("{} ({} de la taille d'origine)", "{} ({} of the original size)", format_size(inspection.archive_size), percent(inspection.archive_size, size))),
    ];
    if traps > 0 {
        rows.push((tr("Éléments piégés", "Trapped items").to_string(), traps.to_string()));
    }
    if others > 0 {
        rows.push((tr("Éléments qui ne seront pas extraits (chiffrés, compression non prise en charge, noms refusés)", "Items that will not be extracted (password-protected, unsupported compression, refused names)").to_string(), others.to_string()));
    }
    if !inspection.comment.is_empty() {
        rows.push((tr("Commentaire de l'archive", "Archive comment").to_string(), clip(&inspection.comment, 300)));
    }
    rows
}

fn clip(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        text.to_string()
    } else {
        format!("{}…", text.chars().take(max).collect::<String>())
    }
}

/// Mise en garde sur la taille : une petite archive qui gonfle énormément est le signe d'une « bombe de décompression ».
fn bomb_warning(inspection: &Inspection) -> Option<String> {
    let size: u64 = inspection.entries.iter().map(|e| e.size).sum();
    let ratio = size / inspection.archive_size.max(1);
    (size > 1024 * 1024 * 1024 && ratio >= 100).then(|| {
        tf!(
            "Attention : cette archive de {} se déploierait en {} (×{ratio}). C'est le signe possible d'une « bombe de décompression » : n'extrayez que si vous connaissez son origine et avez la place.",
            "Warning: this {} archive would expand to {} (×{ratio}). That can be the sign of a “decompression bomb”: only extract it if you know where it comes from and have the room.",
            format_size(inspection.archive_size),
            format_size(size)
        )
    })
}

fn verdict(inspection: &Inspection) -> String {
    let (traps, _) = count_problems(inspection);
    if traps > 0 {
        tf!(
            "ATTENTION : {traps} élément(s) piégé(s) (chemin qui sort du dossier de destination, ou lien symbolique). Multitool les ignore à l'extraction ; n'extrayez pas cette archive avec un logiciel dont vous ne savez pas qu'il vérifie les chemins.",
            "WARNING: {traps} trapped item(s) (path leaving the destination folder, or symbolic link). Multitool ignores them when extracting; do not extract this archive with software you do not know to check paths."
        )
    } else {
        tr("Rien d'anormal repéré dans la liste des éléments (noms, liens, chiffrement). Cela ne garantit pas que le contenu soit sain.", "Nothing abnormal spotted in the list of items (names, links, encryption). That does not guarantee the content is harmless.").to_string()
    }
}

fn remark(entry: &EntryInfo) -> String {
    entry.problem.map(|p| p.label()).unwrap_or_default()
}

fn list(input: &Input) -> Result<Output, UtilityError> {
    let inspection = archive::inspect(&archive_path(input)?).map_err(bad)?;
    let mut rows = vec![(tr("Verdict", "Verdict").to_string(), verdict(&inspection))];
    rows.extend(summary_rows(&inspection));
    let mut grid = Grid::new(&[tr("Nom", "Name"), tr("Taille", "Size"), tr("Compressé", "Compressed"), tr("Date", "Date"), tr("Remarque", "Remark")]);
    for entry in inspection.entries.iter().take(MAX_ROWS) {
        let (size, packed) = if entry.dir { (String::new(), String::new()) } else { (format_size(entry.size), format_size(entry.packed)) };
        let name = if entry.dir && !entry.name.ends_with('/') { format!("{}/", entry.name) } else { entry.name.clone() };
        grid.push(vec![name, size, packed, entry.modified.clone(), remark(entry)]);
    }
    let mut text = String::new();
    if inspection.entries.len() > MAX_ROWS {
        text.push_str(&tf!("Les {MAX_ROWS} premiers éléments sur {} sont listés.\n", "The first {MAX_ROWS} items out of {} are listed.\n", inspection.entries.len()));
    }
    if let Some(warning) = bomb_warning(&inspection) {
        text.push_str(&warning);
        text.push('\n');
    }
    text.push_str(tr("Rien n'a été extrait : la liste est lue dans l'archive sans rien décompresser.", "Nothing was extracted: the list is read from the archive without decompressing anything."));
    Ok(Output::table(rows).with_grid(grid).with_text(text))
}

// ---------------------------------------------------------------------------------------------------------------------------
// Extraire

#[derive(Debug, Serialize, Deserialize)]
struct ExtractContext {
    archive: String,
    root: String,
    overwrite: bool,
    /// Taille de l'archive à l'aperçu : si elle change avant le clic, on refuse.
    size: u64,
}

/// Dossier où les éléments seront écrits.
fn extraction_root(input: &Input, archive: &Path) -> Result<PathBuf, UtilityError> {
    let dest = destination(input)?;
    if !input.bool("subfolder") {
        return Ok(dest);
    }
    let stem = archive.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
    Ok(dest.join(create::clean_stem(&stem, "archive")))
}

fn size_cell(entry: &EntryInfo) -> (String, String) {
    if entry.dir {
        (String::new(), String::new())
    } else {
        (format_size(entry.size), format_size(entry.packed))
    }
}

/// Une ligne par élément, ou une ligne par premier dossier quand l'archive en compte trop.
fn extraction_rows(inspection: &Inspection, root: &Path, overwrite: bool, selection: &mut Selection) {
    if inspection.entries.len() <= MAX_ROWS {
        for entry in &inspection.entries {
            let name = if entry.dir && !entry.name.ends_with('/') { format!("{}/", entry.name) } else { entry.name.clone() };
            let (size, packed) = size_cell(entry);
            let target = entry.problem.is_none().then(|| archive::safe_relative(&entry.name, cfg!(windows)).ok()).flatten().map(|rel| root.join(rel));
            let exists = !entry.dir && target.is_some_and(|t| std::fs::symlink_metadata(t).is_ok());
            let key = format!("f:{}", entry.name);
            match (entry.problem, exists) {
                (Some(problem), _) => selection.push(key, vec![name, size, packed, problem.label()], false),
                (None, true) if !overwrite => selection.push(key, vec![name, size, packed, tr("existe déjà : ne sera pas remplacé", "already exists: will not be replaced").into()], false),
                (None, true) => selection.push_warned(key, vec![name, size, packed, tr("existe déjà", "already exists").into()], true, tr("Ce fichier existe déjà : il sera remplacé.", "This file already exists: it will be replaced.")),
                (None, false) => selection.push(key, vec![name, size, packed, String::new()], true),
            }
        }
        return;
    }
    let mut groups: BTreeMap<String, (usize, usize, u64, u64)> = BTreeMap::new();
    for entry in &inspection.entries {
        let group = groups.entry(archive::top_of(&entry.name)).or_default();
        group.0 += 1;
        group.1 += usize::from(entry.problem.is_some());
        group.2 += entry.size;
        group.3 += entry.packed;
    }
    for (top, (count, refused, size, packed)) in groups {
        let remark = if refused == 0 { tf!("{count} élément(s)", "{count} item(s)") } else { tf!("{count} élément(s), dont {refused} refusé(s)", "{count} item(s), {refused} of them refused") };
        selection.push(format!("g:{top}"), vec![top, format_size(size), format_size(packed), remark], refused < count);
    }
}

fn extract_preview(input: &Input) -> Result<Output, UtilityError> {
    let archive = archive_path(input)?;
    let inspection = archive::inspect(&archive).map_err(bad)?;
    let root = extraction_root(input, &archive)?;
    let overwrite = input.bool("overwrite");
    let mut selection = Selection::new(&tf!("Éléments de l'archive, à extraire dans « {} »", "Items of the archive, to extract into “{}”", root.display()), &[tr("Élément", "Item"), tr("Taille", "Size"), tr("Compressé", "Compressed"), tr("Remarque", "Remark")]);
    selection.empty_message = tr("L'archive est vide.", "The archive is empty.").into();
    extraction_rows(&inspection, &root, overwrite, &mut selection);
    selection.context = serde_json::to_string(&ExtractContext { archive: archive.to_string_lossy().into_owned(), root: root.to_string_lossy().into_owned(), overwrite, size: inspection.archive_size }).unwrap_or_default();
    selection.actions = vec![ResultAction::new("extract", tr("Extraire les éléments cochés", "Extract the ticked items"))
        .selecting(1, None)
        .confirm(&tf!("Extraire {{n}} élément(s) dans « {} » ? Aucun lien ne sera créé et rien ne sera remplacé sans que vous l'ayez demandé.", "Extract {{n}} item(s) into “{}”? No link will be created and nothing will be replaced unless you asked for it.", root.display()))];
    let size: u64 = inspection.entries.iter().map(|e| e.size).sum();
    let mut rows = vec![(tr("Verdict", "Verdict").to_string(), verdict(&inspection))];
    rows.extend(summary_rows(&inspection));
    rows.push((tr("Destination", "Destination").to_string(), root.display().to_string()));
    if let Some(free) = archive::free_space(&root) {
        let enough = if size > free { tr(" : PAS ASSEZ de place", ": NOT ENOUGH room") } else { "" };
        rows.push((tr("Espace libre à destination", "Free space at the destination").to_string(), format!("{}{enough}", format_size(free))));
    }
    let mut text = String::new();
    if let Some(warning) = bomb_warning(&inspection) {
        text.push_str(&warning);
        text.push('\n');
    }
    if inspection.entries.len() > MAX_ROWS {
        text.push_str(&tf!("Cette archive compte {} éléments : ils sont regroupés par premier dossier (cocher une ligne extrait tout ce qu'elle contient).\n", "This archive holds {} items: they are grouped by first folder (ticking a line extracts everything it contains).\n", inspection.entries.len()));
    }
    text.push_str(tr("Rien n'est écrit avant le clic sur le bouton. Les éléments refusés sont décochés, avec la raison. Les dates des fichiers sont conservées.", "Nothing is written before you click the button. Refused items are unticked, with the reason. File dates are kept."));
    Ok(Output::table(rows).with_selection(selection).with_text(text))
}

fn extract_apply(context: &ExtractContext, keys: &[String], progress: &dyn Fn(ProgressUpdate)) -> Result<Output, UtilityError> {
    let archive = PathBuf::from(&context.archive);
    let size = std::fs::metadata(&archive).map(|m| m.len()).unwrap_or(0);
    if size != context.size {
        return Err(UtilityError::Failed(tr("L'archive a changé depuis l'aperçu : relancez l'aperçu.", "The archive changed since the preview: run the preview again.").into()));
    }
    let root = PathBuf::from(&context.root);
    let report = archive::extract(&archive, &root, &Wanted::from_keys(keys), context.overwrite, progress).map_err(UtilityError::Failed)?;
    let mut rows = vec![
        (tr("Fichiers extraits", "Files extracted").to_string(), report.files.to_string()),
        (tr("Dossiers créés", "Folders created").to_string(), report.folders.to_string()),
        (tr("Données écrites", "Data written").to_string(), format_size(report.bytes)),
        (tr("Non extraits", "Not extracted").to_string(), report.skipped.len().to_string()),
        (tr("Destination", "Destination").to_string(), root.display().to_string()),
    ];
    if report.files + report.folders == 0 {
        rows.insert(0, (tr("Verdict", "Verdict").to_string(), tr("Rien n'a été extrait : voyez la liste des éléments non extraits.", "Nothing was extracted: see the list of items not extracted.").to_string()));
    }
    let mut output = Output::table(rows);
    if !report.skipped.is_empty() {
        let mut grid = Grid::new(&[tr("Élément", "Item"), tr("Raison", "Reason")]);
        for (name, reason) in report.skipped.iter().take(MAX_SKIPPED_SHOWN) {
            grid.push(vec![name.clone(), reason.clone()]);
        }
        output = output.with_grid(grid);
    }
    let mut text = tr("Les fichiers sont dans le dossier de destination. Aucun lien symbolique n'a été créé.", "The files are in the destination folder. No symbolic link was created.").to_string();
    if report.skipped.len() > MAX_SKIPPED_SHOWN {
        text.push('\n');
        text.push_str(&tf!("{MAX_SKIPPED_SHOWN} lignes sur {} sont détaillées.", "{MAX_SKIPPED_SHOWN} lines out of {} are detailed.", report.skipped.len()));
    }
    Ok(output.with_text(text))
}

// ---------------------------------------------------------------------------------------------------------------------------
// Créer

#[derive(Debug, Serialize, Deserialize)]
struct CreateContext {
    folder: String,
    destination: String,
    stem: String,
    level: String,
    hidden: bool,
}

/// Éléments placés directement dans le dossier (liens exclus), triés par nom, et nombre de liens écartés.
fn top_level(folder: &Path, hidden: bool) -> Result<(Vec<String>, usize), UtilityError> {
    let read = std::fs::read_dir(folder).map_err(|e| bad(tf!("Dossier illisible : {e}", "Unreadable folder: {e}")))?;
    let (mut names, mut links) = (Vec::new(), 0);
    for entry in read.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !hidden && create::is_hidden(&name) {
            continue;
        }
        match std::fs::symlink_metadata(entry.path()) {
            Ok(meta) if crate::modules::disk_tools::walk::is_link(&meta) => links += 1,
            Ok(meta) if meta.is_file() || meta.is_dir() => names.push(name),
            _ => {}
        }
    }
    names.sort();
    Ok((names, links))
}

fn create_preview(input: &Input, progress: &dyn Fn(ProgressUpdate)) -> Result<Output, UtilityError> {
    let folder_text = path_field(input, "folder");
    let folder = PathBuf::from(&folder_text);
    if folder_text.is_empty() || !folder.is_dir() {
        return Err(bad(tr("Choisissez le dossier à compresser.", "Choose the folder to compress.")));
    }
    if folder.parent().is_none() {
        return Err(bad(tr("Choisissez un dossier précis, pas la racine d'un disque.", "Choose a specific folder, not the root of a disk.")));
    }
    let dest = destination(input)?;
    let level = input.string("level");
    if create::Level::from_id(&level).is_none() {
        return Err(bad(tf!("Niveau de compression inconnu : {level}", "Unknown compression level: {level}")));
    }
    let hidden = input.bool("hidden");
    progress(ProgressUpdate::indeterminate(tr("Lecture du dossier…", "Reading the folder…")));
    let (names, links) = top_level(&folder, hidden)?;
    let found = create::gather(&folder, &names, hidden, &[]);
    let mut counts: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    for file in &found.files {
        let entry = counts.entry(archive::top_of(&file.name)).or_default();
        entry.0 += 1;
        entry.1 += file.size;
    }
    let folder_name = folder.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let stem = create::clean_stem(&input.string("name"), &create::clean_stem(&folder_name, "archive"));
    let target = create::free_path(&dest, &stem);
    let mut selection = Selection::new(&tf!("Éléments de « {} » à mettre dans l'archive", "Items of “{}” to put in the archive", folder.display()), &[tr("Élément", "Item"), tr("Type", "Type"), tr("Fichiers", "Files"), tr("Taille", "Size")]);
    selection.empty_message = tr("Le dossier est vide.", "The folder is empty.").into();
    for name in &names {
        let is_dir = folder.join(name).is_dir();
        let (files, bytes) = counts.get(name).copied().unwrap_or_default();
        let kind = if is_dir { tr("Dossier", "Folder") } else { tr("Fichier", "File") };
        selection.push(name.clone(), vec![if is_dir { format!("{name}/") } else { name.clone() }, kind.to_string(), files.to_string(), format_size(bytes)], true);
    }
    selection.context = serde_json::to_string(&CreateContext { folder: folder.to_string_lossy().into_owned(), destination: dest.to_string_lossy().into_owned(), stem, level, hidden }).unwrap_or_default();
    selection.actions = vec![ResultAction::new("create", tr("Créer l'archive avec les éléments cochés", "Create the archive with the ticked items")).selecting(1, None)];
    let total: u64 = found.files.iter().map(|f| f.size).sum();
    let mut rows = vec![
        (tr("Dossier", "Folder").to_string(), folder.display().to_string()),
        (tr("Archive qui sera créée", "Archive that will be created").to_string(), target.display().to_string()),
        (tr("Fichiers", "Files").to_string(), found.files.len().to_string()),
        (tr("Taille avant compression", "Size before compression").to_string(), format_size(total)),
    ];
    if links + found.links > 0 {
        rows.push((tr("Liens non suivis", "Links not followed").to_string(), (links + found.links).to_string()));
    }
    let mut text = tr("Rien n'est écrit avant le clic sur le bouton. Décochez ce que vous ne voulez pas (par exemple un dossier de dépendances). Les liens ne sont pas suivis, et une archive existante n'est jamais remplacée : le nom change (« (2) »).", "Nothing is written before you click the button. Untick what you do not want (for example a dependencies folder). Links are not followed, and an existing archive is never replaced: the name changes (“(2)”).").to_string();
    if found.truncated {
        text.push('\n');
        text.push_str(&tf!("Plus de {} fichiers ou parcours trop long : décochez des dossiers, la création sera refusée au-delà.", "More than {} files or scan too long: untick some folders, creation will be refused beyond that.", create::MAX_FILES));
    }
    if dest.starts_with(&folder) {
        text.push('\n');
        text.push_str(tr("La destination est dans le dossier à compresser : l'archive n'y sera pas incluse.", "The destination is inside the folder to compress: the archive will not be included in itself."));
    }
    Ok(Output::table(rows).with_selection(selection).with_text(text))
}

fn create_apply(context: &CreateContext, keys: &[String], progress: &dyn Fn(ProgressUpdate)) -> Result<Output, UtilityError> {
    let level = create::Level::from_id(&context.level).ok_or_else(|| UtilityError::Failed(tr("Niveau de compression inconnu.", "Unknown compression level.").into()))?;
    let folder = PathBuf::from(&context.folder);
    // Les clés sont des noms directement sous le dossier : on refuse tout ce qui ressemble à un chemin.
    if let Some(wrong) = keys.iter().find(|k| k.contains('/') || k.contains('\\') || k.as_str() == ".." || k.is_empty()) {
        return Err(UtilityError::Failed(tf!("Élément refusé : « {wrong} ».", "Item refused: “{wrong}”.")));
    }
    let created = create::create(&folder, keys, Path::new(&context.destination), &context.stem, level, context.hidden, progress).map_err(UtilityError::Failed)?;
    // Relecture : l'archive doit s'ouvrir et compter autant d'éléments que ce qui a été écrit.
    let check = match archive::inspect(&created.path) {
        Ok(read) if read.entries.len() == created.files + created.dirs => tf!("relue : {} élément(s), liste cohérente", "read back: {} item(s), consistent list", read.entries.len()),
        Ok(read) => return Err(UtilityError::Failed(tf!("L'archive relue compte {} éléments au lieu de {} : ne vous y fiez pas, refaites-la.", "The archive read back holds {} items instead of {}: do not rely on it, make it again.", read.entries.len(), created.files + created.dirs))),
        Err(e) => return Err(UtilityError::Failed(e)),
    };
    let mut rows = vec![
        (tr("Archive créée", "Archive created").to_string(), created.path.display().to_string()),
        (tr("Fichiers", "Files").to_string(), created.files.to_string()),
        (tr("Dossiers", "Folders").to_string(), created.dirs.to_string()),
        (tr("Taille d'origine", "Original size").to_string(), format_size(created.original)),
        (tr("Taille de l'archive", "Archive size").to_string(), tf!("{} ({} de la taille d'origine)", "{} ({} of the original size)", format_size(created.packed), percent(created.packed, created.original))),
        (tr("Contrôle", "Check").to_string(), check),
    ];
    if created.links > 0 {
        rows.push((tr("Liens non suivis", "Links not followed").to_string(), created.links.to_string()));
    }
    if created.unreadable > 0 {
        rows.push((tr("Éléments illisibles laissés de côté", "Unreadable items left out").to_string(), created.unreadable.to_string()));
    }
    let mut output = Output::table(rows);
    if !created.skipped.is_empty() {
        let mut grid = Grid::new(&[tr("Fichier", "File"), tr("Raison", "Reason")]);
        for (name, reason) in created.skipped.iter().take(MAX_SKIPPED_SHOWN) {
            grid.push(vec![name.clone(), reason.clone()]);
        }
        output = output.with_grid(grid);
    }
    Ok(output.with_text(tr("L'archive est un fichier .zip ordinaire : elle s'ouvre avec le système ou n'importe quel outil d'archives.", "The archive is an ordinary .zip file: it opens with the system or any archive tool.")))
}
