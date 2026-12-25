//! « Rangement de dossier » : range les fichiers d'un dossier dans des sous-dossiers, par type (Images, Documents, Vidéos…),
//! par année ou mois de modification, ou par extension. On voit TOUJOURS l'aperçu avant : rien n'est déplacé tant que l'on
//! n'a pas cliqué sur le bouton, jamais un fichier existant n'est écrasé, et un second bouton remet tout à sa place.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use multitool_core::i18n::tr;
use multitool_core::tf;
use jiff::{tz::TimeZone, Timestamp};
use multitool_core::{
    format_size, Field, Input, Output, ProgressUpdate, ResultAction, Selection, Utility, UtilityError, UtilityInfo,
};
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::bulk_rename::{list_files, parse_extensions};
use super::walk::{is_link, split_for_display};

pub struct FolderTidy;

/// Fichiers que l'on laisse toujours en place : cachés (nom commençant par un point) ou fabriqués par le système.
fn is_ignored(name: &str) -> bool {
    name.starts_with('.') || matches!(name.to_lowercase().as_str(), "desktop.ini" | "thumbs.db")
}

impl Utility for FolderTidy {
    fn info(&self) -> UtilityInfo {
        UtilityInfo::new(
            "folder_tidy",
            tr("Rangement de dossier", "Folder tidy-up"),
            tr("Range les fichiers d'un dossier (Téléchargements, Bureau…) dans des sous-dossiers par type, par année ou mois, ou par extension, après un aperçu. Rien n'est écrasé et le rangement s'annule.", "Sorts the files of a folder (Downloads, Desktop…) into subfolders by type, by year or month, or by extension, after a preview. Nothing is overwritten and the tidy-up can be undone."),
            tr("Fichiers", "Files"),
        )
        .order(50)
    }

    fn fields(&self) -> Vec<Field> {
        vec![
            Field::folder("folder", tr("Dossier à ranger", "Folder to tidy")),
            Field::select(
                "mode",
                tr("Ranger par", "Sort by"),
                &[
                    ("type", tr("Type : Images, Documents, Vidéos, Musique, Archives, Programmes, Autres", "Type: Images, Documents, Videos, Music, Archives, Programs, Other")),
                    ("year", tr("Année de modification : « 2026 »", "Year of modification: “2026”")),
                    ("month", tr("Mois de modification : « 2026-12 »", "Month of modification: “2026-12”")),
                    ("extension", tr("Extension : « jpg », « pdf »…", "Extension: “jpg”, “pdf”…")),
                ],
            )
            .default_value(json!("type")),
            Field::text("extensions", tr("Seulement ces extensions", "Only these extensions")).placeholder(tr("ex. jpg, png, pdf (vide = tous les fichiers)", "e.g. jpg, png, pdf (empty = all files)")).optional(),
            Field::checkbox("recursive", tr("Inclure les fichiers des sous-dossiers (déconseillé pour un projet ou un logiciel : ses fichiers seraient déplacés)", "Include the files of subfolders (not recommended for a project or a program: its files would be moved)")),
        ]
    }

    fn run(&self, input: &Input) -> Result<Output, UtilityError> {
        self.run_with_progress(input, &|_| {})
    }

    fn run_with_progress(&self, input: &Input, progress: &dyn Fn(ProgressUpdate)) -> Result<Output, UtilityError> {
        let text = input.string("folder");
        let root = PathBuf::from(text.trim().trim_matches('"'));
        if text.trim().is_empty() || !root.is_dir() {
            return Err(UtilityError::InvalidInput(tr("Choisissez un dossier existant.", "Choose an existing folder.").into()));
        }
        if root.parent().is_none() {
            return Err(UtilityError::InvalidInput(tr("Choisissez un dossier précis, pas la racine d'un disque.", "Choose a specific folder, not the root of a disk.").into()));
        }
        let mode = Mode::from_id(&input.string("mode")).ok_or_else(|| UtilityError::InvalidInput(tr("Mode de rangement inconnu.", "Unknown tidy-up mode.").into()))?;
        let extensions = parse_extensions(&input.string("extensions"));
        progress(ProgressUpdate::indeterminate(tr("Lecture du dossier…", "Reading the folder…")));
        let files = list_files(&root, input.bool("recursive"), &extensions)?;
        let plan = make_plan(&root, &files, mode, &TimeZone::system());
        Ok(preview(&root, &plan, files.len()))
    }

    fn result_action(
        &self,
        action: &str,
        keys: &[String],
        context: &str,
        _input: &Input,
        progress: &dyn Fn(ProgressUpdate),
    ) -> Result<Output, UtilityError> {
        if keys.is_empty() {
            return Err(UtilityError::InvalidInput(tr("Cochez au moins un fichier.", "Tick at least one file.").into()));
        }
        let lost = |_| UtilityError::Failed(tr("Le contexte est perdu : relancez l'aperçu.", "The context is lost: run the preview again.").into());
        match action {
            "tidy" => {
                let plan: Plan = serde_json::from_str(context).map_err(lost)?;
                Ok(apply(&plan, keys, progress))
            }
            "undo" => {
                let undo: Undo = serde_json::from_str(context).map_err(lost)?;
                Ok(revert(&undo, keys, progress))
            }
            other => Err(UtilityError::NotFound(tf!("action « {other} »", "action “{other}”"))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Type,
    Year,
    Month,
    Extension,
}

impl Mode {
    /// Mode de rangement désigné par un identifiant de la liste déroulante (type, année, mois, extension).
    fn from_id(id: &str) -> Option<Self> {
        Some(match id {
            "type" => Self::Type,
            "year" => Self::Year,
            "month" => Self::Month,
            "extension" => Self::Extension,
            _ => return None,
        })
    }
}

/// Famille d'un fichier d'après son extension (en minuscules, sans le point). Le nom est celui du dossier créé : il suit la langue
/// de l'interface au moment du rangement.
pub fn category(extension: &str) -> &'static str {
    /// (nom en français, nom en anglais, extensions).
    const FAMILIES: [(&str, &str, &[&str]); 6] = [
        ("Images", "Images", &["jpg", "jpeg", "png", "gif", "bmp", "webp", "tif", "tiff", "heic", "heif", "svg", "ico", "raw", "cr2", "nef", "arw", "dng"]),
        ("Documents", "Documents", &["pdf", "doc", "docx", "odt", "rtf", "txt", "md", "xls", "xlsx", "ods", "csv", "ppt", "pptx", "odp", "epub", "mobi", "pages", "numbers", "key", "tex"]),
        ("Vidéos", "Videos", &["mp4", "mkv", "avi", "mov", "wmv", "flv", "webm", "m4v", "mpg", "mpeg", "3gp"]),
        ("Musique", "Music", &["mp3", "wav", "flac", "aac", "ogg", "m4a", "wma", "opus", "aiff", "mid", "midi"]),
        ("Archives", "Archives", &["zip", "rar", "7z", "tar", "gz", "bz2", "xz", "tgz", "iso"]),
        ("Programmes", "Programs", &["exe", "msi", "dmg", "pkg", "deb", "rpm", "appimage", "apk", "bat", "sh", "ps1", "jar"]),
    ];
    FAMILIES
        .iter()
        .find(|(_, _, extensions)| extensions.contains(&extension))
        .map_or(tr("Autres", "Other"), |(french, english, _)| tr(french, english))
}

/// Nom de dossier tiré d'une extension : lettres et chiffres seulement, pour ne jamais produire un chemin invalide.
fn extension_folder(extension: &str) -> String {
    let clean: String = extension.chars().filter(|c| c.is_alphanumeric()).take(20).collect();
    if clean.is_empty() { tr("sans extension", "no extension").into() } else { clean.to_lowercase() }
}

/// Sous-dossier de destination d'un fichier, ou `None` si sa date de modification est illisible.
fn destination_folder(mode: Mode, path: &Path, modified: Option<SystemTime>, tz: &TimeZone) -> Option<String> {
    let extension = path.extension().map(|e| e.to_string_lossy().to_lowercase()).unwrap_or_default();
    match mode {
        Mode::Type => Some(category(&extension).to_string()),
        Mode::Extension => Some(extension_folder(&extension)),
        Mode::Year | Mode::Month => {
            let moment = Timestamp::try_from(modified?).ok()?.to_zoned(tz.clone());
            Some(if mode == Mode::Year { format!("{:04}", moment.year()) } else { format!("{:04}-{:02}", moment.year(), moment.month()) })
        }
    }
}

/// Une ligne de l'aperçu, conservée dans le contexte pour que le clic applique exactement ce qui a été montré.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Planned {
    /// Chemin actuel complet.
    pub old: String,
    /// Sous-dossier de destination, relatif au dossier choisi.
    pub folder: String,
    /// Chemin de destination complet.
    pub target: String,
    pub size: u64,
    /// Raison pour laquelle on ne déplacera pas le fichier (« déjà rangé » ou un conflit) ; vide : déplacement possible.
    pub problem: String,
}

/// Raison « déjà rangé » : elle sert aussi de clé (comparaison `p.problem == ALREADY`), elle reste donc en français dans le plan.
const ALREADY: &str = "déjà rangé";

/// Texte affiché d'une raison de refus : seule `ALREADY` est une clé à traduire, les autres raisons sont déjà dans la langue du moment.
fn problem_label(problem: &str) -> String {
    if problem == ALREADY {
        tr("déjà rangé", "already tidy").to_string()
    } else {
        problem.to_string()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Plan {
    pub items: Vec<Planned>,
    /// Fichiers cachés ou système laissés en place.
    pub ignored: usize,
}

/// Calcule le dossier de destination de chaque fichier et repère ceux qui ne seront pas déplacés (déjà rangé, nom déjà pris, dossier de même nom).
pub fn make_plan(root: &Path, files: &[PathBuf], mode: Mode, tz: &TimeZone) -> Plan {
    let mut items = Vec::new();
    let mut ignored = 0;
    let mut taken: HashSet<String> = HashSet::new();
    for path in files {
        let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        if is_ignored(&name) {
            ignored += 1;
            continue;
        }
        let meta = fs::metadata(path).ok();
        let size = meta.as_ref().map_or(0, |m| m.len());
        let folder = destination_folder(mode, path, meta.and_then(|m| m.modified().ok()), tz);
        let (folder_name, problem) = match &folder {
            None => (String::new(), tr("date de modification illisible", "unreadable modification date").to_string()),
            Some(folder) => (folder.clone(), String::new()),
        };
        let dir = root.join(&folder_name);
        let target = dir.join(&name);
        let problem = if !problem.is_empty() {
            problem
        } else if path.parent() == Some(dir.as_path()) {
            ALREADY.to_string()
        } else if fs::symlink_metadata(&target).is_ok() {
            tf!("un fichier nommé « {name} » existe déjà dans « {folder_name} »", "a file named “{name}” already exists in “{folder_name}”")
        } else if !taken.insert(target.to_string_lossy().to_lowercase()) {
            tf!("un autre fichier à ranger porte le même nom « {name} »", "another file to tidy has the same name “{name}”")
        } else {
            String::new()
        };
        items.push(Planned { old: path.to_string_lossy().into_owned(), folder: folder_name, target: target.to_string_lossy().into_owned(), size, problem });
    }
    Plan { items, ignored }
}

/// Aperçu : récapitulatif et tableau à cocher (fichier, dossier de destination, état) avec le bouton de rangement.
fn preview(root: &Path, plan: &Plan, examined: usize) -> Output {
    let ready: Vec<&Planned> = plan.items.iter().filter(|p| p.problem.is_empty()).collect();
    let already = plan.items.iter().filter(|p| p.problem == ALREADY).count();
    let conflicts = plan.items.len() - ready.len() - already;
    let new_folders: HashSet<&str> = ready.iter().filter(|p| !root.join(&p.folder).exists()).map(|p| p.folder.as_str()).collect();
    let mut selection = Selection::new(&tf!("Aperçu du rangement de {}", "Tidy-up preview of {}", root.display()), &[tr("Fichier", "File"), tr("Sera rangé dans", "Will be moved to"), tr("Taille", "Size"), tr("Dossier actuel", "Current folder"), tr("État", "Status")]);
    selection.empty_message = tr("Aucun fichier à ranger.", "No file to tidy.").into();
    for p in plan.items.iter().filter(|p| p.problem != ALREADY) {
        let (name, current) = split_for_display(Path::new(&p.old));
        selection.push(
            p.old.clone(),
            vec![
                name,
                p.folder.clone(),
                format_size(p.size),
                current,
                if p.problem.is_empty() { tr("Prêt", "Ready").into() } else { tf!("Ignoré : {}", "Skipped: {}", problem_label(&p.problem)) },
            ],
            p.problem.is_empty(),
        );
    }
    selection.context = serde_json::to_string(plan).unwrap_or_default();
    selection.actions = vec![ResultAction::new("tidy", tr("Ranger les fichiers cochés", "Tidy the ticked files"))
        .selecting(1, None)
        .confirm(tr("Déplacer {n} fichier(s) dans des sous-dossiers ? Aucun fichier existant ne sera écrasé, et un bouton permettra de tout remettre en place.", "Move {n} file(s) into subfolders? No existing file will be overwritten, and a button will let you put everything back."))];
    Output::table(vec![
        (tr("Fichiers examinés", "Files examined"), examined.to_string()),
        (tr("À ranger", "To tidy"), ready.len().to_string()),
        (tr("Déjà rangés", "Already tidy"), already.to_string()),
        (tr("Ignorés (conflit de nom ou date illisible)", "Skipped (name conflict or unreadable date)"), conflicts.to_string()),
        (tr("Cachés ou système, laissés en place", "Hidden or system, left in place"), plan.ignored.to_string()),
        (tr("Dossiers qui seront créés", "Folders that will be created"), new_folders.len().to_string()),
    ])
    .with_selection(selection)
    .with_text(tr("Vérifiez la colonne « Sera rangé dans » : rien n'est déplacé avant le clic sur le bouton. Les fichiers en conflit sont décochés. Les fichiers cachés (nom commençant par un point), desktop.ini et Thumbs.db ne sont jamais touchés. Les dates sont celles de la dernière modification, à l'heure de cet ordinateur.", "Check the “Will be moved to” column: nothing is moved until you click the button. Files in conflict are unticked. Hidden files (name starting with a dot), desktop.ini and Thumbs.db are never touched. Dates are those of the last modification, in this computer's time zone."))
}

/// Ce qu'il faut pour tout remettre en place.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Undo {
    /// (chemin d'origine, chemin après rangement).
    pub moves: Vec<(String, String)>,
    /// Dossiers créés par le rangement (supprimés au retour s'ils sont vides).
    pub created: Vec<String>,
}

/// Déplace les fichiers cochés : revérifie chacun au moment du clic (il a pu changer entre-temps).
fn apply(plan: &Plan, keys: &[String], progress: &dyn Fn(ProgressUpdate)) -> Output {
    let mut moves: Vec<(String, String)> = Vec::new();
    let mut created: Vec<String> = Vec::new();
    let mut problems: Vec<(String, String)> = Vec::new();
    for (index, key) in keys.iter().enumerate() {
        progress(ProgressUpdate::new(index as f64 / keys.len() as f64, tf!("Rangement : {} sur {}", "Tidying: {} of {}", index + 1, keys.len())));
        let verdict = (|| -> Result<String, String> {
            let p = plan.items.iter().find(|p| &p.old == key).ok_or(tr("ne fait pas partie de l'aperçu", "is not part of the preview"))?;
            if !p.problem.is_empty() {
                return Err(p.problem.clone());
            }
            let old = Path::new(&p.old);
            let meta = fs::symlink_metadata(old).map_err(|_| tr("n'existe plus", "no longer exists"))?;
            if !meta.is_file() || is_link(&meta) {
                return Err(tr("n'est plus un fichier ordinaire", "is no longer an ordinary file").into());
            }
            let target = Path::new(&p.target);
            // `rename` remplace en silence sous Unix : on refuse donc nous-mêmes d'écraser.
            if fs::symlink_metadata(target).is_ok() {
                return Err(tr("ce nom existe déjà à destination", "this name already exists at the destination").into());
            }
            if let Some(dir) = target.parent() {
                if !dir.exists() {
                    fs::create_dir_all(dir).map_err(|e| tf!("dossier impossible à créer ({e})", "cannot create the folder ({e})"))?;
                    created.push(dir.to_string_lossy().into_owned());
                }
            }
            fs::rename(old, target).map_err(|e| e.to_string())?;
            Ok(p.target.clone())
        })();
        match verdict {
            Ok(target) => moves.push((key.clone(), target)),
            Err(reason) => problems.push((key.clone(), reason)),
        }
    }
    let mut selection = Selection::new(tr("Fichiers rangés", "Files tidied"), &[tr("Fichier", "File"), tr("Rangé dans", "Moved to"), tr("Dossier d'origine", "Original folder")]);
    selection.empty_message = tr("Aucun fichier n'a pu être rangé.", "No file could be tidied.").into();
    for (from, to) in &moves {
        let (name, origin) = split_for_display(Path::new(from));
        let folder = Path::new(to).parent().and_then(|p| p.file_name()).map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        selection.push(to.clone(), vec![name, folder, origin], true);
    }
    let undo = Undo { moves: moves.clone(), created: created.clone() };
    selection.context = serde_json::to_string(&undo).unwrap_or_default();
    if !moves.is_empty() {
        selection.actions = vec![ResultAction::new("undo", tr("Remettre les fichiers cochés à leur place", "Put the ticked files back"))
            .selecting(1, None)
            .confirm(tr("Remettre {n} fichier(s) dans leur dossier d'origine ?", "Put {n} file(s) back in their original folder?"))];
    }
    let mut out = Output::table(vec![(tr("Fichiers rangés", "Files tidied"), moves.len().to_string()), (tr("Ignorés", "Skipped"), problems.len().to_string()), (tr("Dossiers créés", "Folders created"), created.len().to_string())]).with_selection(selection);
    if !problems.is_empty() {
        let mut grid = multitool_core::Grid::new(&[tr("Fichier ignoré", "Skipped file"), tr("Raison", "Reason")]);
        for (key, reason) in &problems {
            grid.push(vec![split_for_display(Path::new(key)).0, reason.clone()]);
        }
        out = out.with_grid(grid);
    }
    out.with_text(tr("Le bouton ci-dessus remet les fichiers cochés dans leur dossier d'origine tant que cette fenêtre de résultat est affichée.", "The button above puts the ticked files back in their original folder as long as this result window is shown."))
}

/// Remet les fichiers cochés à leur place, sans jamais écraser, puis retire les dossiers créés qui sont redevenus vides.
fn revert(undo: &Undo, keys: &[String], progress: &dyn Fn(ProgressUpdate)) -> Output {
    let mut grid = multitool_core::Grid::new(&[tr("Résultat", "Result"), tr("Fichier", "File"), tr("Dossier d'origine", "Original folder")]);
    let (mut restored, mut skipped) = (0u64, 0u64);
    for (index, key) in keys.iter().enumerate() {
        progress(ProgressUpdate::new(index as f64 / keys.len() as f64, tf!("Retour : {} sur {}", "Putting back: {} of {}", index + 1, keys.len())));
        let entry = undo.moves.iter().find(|(_, to)| to == key);
        let verdict = (|| -> Result<(), String> {
            let (from, to) = entry.ok_or(tr("ne fait pas partie du rangement", "is not part of the tidy-up"))?;
            let (from, to) = (Path::new(from), Path::new(to));
            let meta = fs::symlink_metadata(to).map_err(|_| tr("n'est plus là où il a été rangé", "is no longer where it was put"))?;
            if !meta.is_file() || is_link(&meta) {
                return Err(tr("n'est plus un fichier ordinaire", "is no longer an ordinary file").into());
            }
            if fs::symlink_metadata(from).is_ok() {
                return Err(tr("un fichier de ce nom existe déjà à l'emplacement d'origine", "a file with this name already exists at the original location").into());
            }
            if let Some(dir) = from.parent() {
                fs::create_dir_all(dir).map_err(|e| tf!("dossier d'origine impossible à recréer ({e})", "cannot recreate the original folder ({e})"))?;
            }
            fs::rename(to, from).map_err(|e| e.to_string())
        })();
        let (name, origin) = entry.map_or_else(|| (split_for_display(Path::new(key)).0, String::new()), |(from, _)| split_for_display(Path::new(from)));
        match verdict {
            Ok(()) => {
                restored += 1;
                grid.push(vec![tr("Remis en place", "Put back").into(), name, origin]);
            }
            Err(reason) => {
                skipped += 1;
                grid.push(vec![tf!("Ignoré : {reason}", "Skipped: {reason}"), name, origin]);
            }
        }
    }
    // Les dossiers les plus profonds d'abord ; `remove_dir` refuse un dossier qui n'est pas vide.
    let mut created = undo.created.clone();
    created.sort_by_key(|dir| std::cmp::Reverse(dir.len()));
    let removed = created.iter().filter(|dir| fs::remove_dir(dir).is_ok()).count();
    Output::table(vec![(tr("Remis en place", "Put back"), restored.to_string()), (tr("Ignorés", "Skipped"), skipped.to_string()), (tr("Dossiers vides supprimés", "Empty folders removed"), removed.to_string())]).with_grid(grid)
}

#[cfg(test)]
mod tests {
    use super::super::walk::testing::{put, scratch};
    use super::*;
    use std::time::Duration;

    fn utc() -> TimeZone {
        TimeZone::UTC
    }

    fn plan_of(root: &Path, mode: Mode, recursive: bool) -> Plan {
        let files = list_files(root, recursive, &HashSet::new()).unwrap();
        make_plan(root, &files, mode, &utc())
    }

    fn run_tidy(plan: &Plan) -> Output {
        let keys: Vec<String> = plan.items.iter().filter(|p| p.problem.is_empty()).map(|p| p.old.clone()).collect();
        apply(plan, &keys, &|_| {})
    }

    fn rows(output: &Output) -> Vec<String> {
        output.selection.as_ref().map(|s| s.rows.iter().map(|r| r.cells[0].clone()).collect()).unwrap_or_default()
    }

    fn set_modified(path: &Path, seconds_since_epoch: u64) {
        let file = fs::OpenOptions::new().write(true).open(path).unwrap();
        file.set_modified(SystemTime::UNIX_EPOCH + Duration::from_secs(seconds_since_epoch)).unwrap();
    }

    #[test]
    fn categories_cover_common_extensions() {
        for (extension, family) in [("jpg", "Images"), ("pdf", "Documents"), ("mkv", "Vidéos"), ("flac", "Musique"), ("zip", "Archives"), ("exe", "Programmes"), ("xyz", "Autres"), ("", "Autres")] {
            assert_eq!(category(extension), family, "{extension}");
        }
        assert_eq!(category(&"JPG".to_lowercase()), "Images");
        assert_eq!(extension_folder("JPG"), "jpg");
        assert_eq!(extension_folder(""), "sans extension");
        assert_eq!(extension_folder("a/b:c*"), "abc", "aucun caractère de chemin ne passe");
    }

    #[test]
    fn by_type_preview_then_tidy_then_undo() {
        let root = scratch("tidy-type");
        for name in ["photo.JPG", "cv.pdf", "chanson.mp3", "pack.zip", "LISEZMOI", "film.mkv"] {
            put(&root.join(name), name.as_bytes());
        }
        put(&root.join(".cache"), b"x");
        put(&root.join("desktop.ini"), b"x");
        put(&root.join("sous").join("ignore.jpg"), b"x");
        let plan = plan_of(&root, Mode::Type, false);
        assert_eq!(plan.items.len(), 6, "le fichier d'un sous-dossier n'est pas listé hors récursivité");
        assert_eq!(plan.ignored, 2);
        let by_name = |n: &str| plan.items.iter().find(|p| p.old.ends_with(n)).unwrap().folder.clone();
        assert_eq!((by_name("photo.JPG"), by_name("cv.pdf"), by_name("LISEZMOI")), ("Images".into(), "Documents".into(), "Autres".into()));

        let preview = preview(&root, &plan, 8);
        assert_eq!(preview.table[1].value, "6");
        assert_eq!(preview.table[5].value, "6", "six dossiers à créer");

        let done = run_tidy(&plan);
        assert_eq!(done.table[0].value, "6");
        assert!(root.join("Images/photo.JPG").is_file() && root.join("Documents/cv.pdf").is_file() && root.join("Vidéos/film.mkv").is_file());
        assert!(!root.join("photo.JPG").exists());
        assert!(root.join(".cache").is_file() && root.join("desktop.ini").is_file() && root.join("sous/ignore.jpg").is_file(), "cachés, système et sous-dossiers intacts");

        // Retour arrière : tout revient, les dossiers créés disparaissent.
        let selection = done.selection.unwrap();
        let keys: Vec<String> = selection.rows.iter().map(|r| r.key.clone()).collect();
        let undo: Undo = serde_json::from_str(&selection.context).unwrap();
        let back = revert(&undo, &keys, &|_| {});
        assert_eq!(back.table[0].value, "6");
        assert_eq!(back.table[2].value, "6");
        assert!(root.join("photo.JPG").is_file() && root.join("LISEZMOI").is_file());
        assert!(!root.join("Images").exists() && !root.join("Autres").exists());
        assert_eq!(fs::read(root.join("cv.pdf")).unwrap(), b"cv.pdf");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn nothing_is_ever_overwritten() {
        let root = scratch("tidy-conflict");
        put(&root.join("a.jpg"), b"nouveau");
        put(&root.join("Images").join("a.jpg"), b"ancien");
        put(&root.join("Images").join("deja.jpg"), b"x");
        put(&root.join("b.png"), b"b");
        let plan = plan_of(&root, Mode::Type, true);
        let a = plan.items.iter().find(|p| p.old.ends_with("a.jpg") && !p.old.contains("Images")).unwrap();
        assert!(a.problem.contains("existe déjà"), "{}", a.problem);
        assert!(plan.items.iter().any(|p| p.old.ends_with("deja.jpg") && p.problem == ALREADY));
        let out = run_tidy(&plan);
        assert_eq!(out.table[0].value, "1", "seul b.png est rangé");
        assert_eq!(fs::read(root.join("a.jpg")).unwrap(), b"nouveau");
        assert_eq!(fs::read(root.join("Images/a.jpg")).unwrap(), b"ancien");
        assert!(root.join("Images/b.png").is_file());
        // Même en forçant la clé du fichier en conflit, rien n'est écrasé.
        let forced = apply(&plan, std::slice::from_ref(&a.old), &|_| {});
        assert_eq!(forced.table[0].value, "0");
        assert_eq!(fs::read(root.join("Images/a.jpg")).unwrap(), b"ancien");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn two_files_with_the_same_name_do_not_collide() {
        let root = scratch("tidy-twins");
        put(&root.join("un").join("rapport.pdf"), b"1");
        put(&root.join("deux").join("rapport.pdf"), b"2");
        let plan = plan_of(&root, Mode::Type, true);
        assert_eq!(plan.items.iter().filter(|p| p.problem.is_empty()).count(), 1);
        assert!(plan.items.iter().any(|p| p.problem.contains("même nom")));
        let out = run_tidy(&plan);
        assert_eq!(out.table[0].value, "1");
        assert_eq!(fs::read_dir(root.join("Documents")).unwrap().count(), 1);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn dates_use_the_given_time_zone() {
        let root = scratch("tidy-dates");
        put(&root.join("nouvel-an.txt"), b"x");
        put(&root.join("ete.txt"), b"x");
        // 31 décembre 2026, 23 h 30 en UTC = 1er janvier 2027, 00 h 30 à Paris.
        set_modified(&root.join("nouvel-an.txt"), 1_798_759_800);
        // 15 juillet 2026, 12 h UTC.
        set_modified(&root.join("ete.txt"), 1_784_116_800);
        let files = list_files(&root, false, &HashSet::new()).unwrap();
        let folders = |mode, tz: &TimeZone| {
            let plan = make_plan(&root, &files, mode, tz);
            let get = |n: &str| plan.items.iter().find(|p| p.old.ends_with(n)).unwrap().folder.clone();
            (get("nouvel-an.txt"), get("ete.txt"))
        };
        assert_eq!(folders(Mode::Year, &utc()), ("2026".into(), "2026".into()));
        let paris = TimeZone::get("Europe/Paris").unwrap();
        assert_eq!(folders(Mode::Year, &paris), ("2027".into(), "2026".into()), "l'heure locale décide de l'année");
        assert_eq!(folders(Mode::Month, &paris), ("2027-01".into(), "2026-07".into()));
        assert_eq!(folders(Mode::Month, &utc()), ("2026-12".into(), "2026-07".into()));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn by_extension_and_recursion() {
        let root = scratch("tidy-ext");
        put(&root.join("a.tar.gz"), b"x");
        put(&root.join("b.PDF"), b"x");
        put(&root.join("note"), b"x");
        put(&root.join("dossier").join("b.pdf"), b"x");
        let top = plan_of(&root, Mode::Extension, false);
        let folders: Vec<&str> = top.items.iter().map(|p| p.folder.as_str()).collect();
        assert_eq!(folders, ["gz", "pdf", "sans extension"]);
        let deep = plan_of(&root, Mode::Extension, true);
        assert_eq!(deep.items.len(), 4);
        let out = run_tidy(&deep);
        assert_eq!(out.table[0].value, "3", "« b.pdf » du sous-dossier porte le même nom (à la casse près) que « b.PDF »");
        assert!(root.join("pdf").is_dir() && root.join("sans extension/note").is_file());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_file_that_changed_after_the_preview_is_not_touched() {
        let root = scratch("tidy-stale");
        put(&root.join("a.jpg"), b"a");
        put(&root.join("b.jpg"), b"b");
        put(&root.join("c.jpg"), b"c");
        let plan = plan_of(&root, Mode::Type, false);
        fs::remove_file(root.join("a.jpg")).unwrap();
        put(&root.join("Images").join("b.jpg"), b"intrus");
        let keys: Vec<String> = plan.items.iter().map(|p| p.old.clone()).collect();
        let out = apply(&plan, &keys, &|_| {});
        assert_eq!((out.table[0].value.as_str(), out.table[1].value.as_str()), ("1", "2"));
        assert_eq!(fs::read(root.join("b.jpg")).unwrap(), b"b");
        assert_eq!(fs::read(root.join("Images/b.jpg")).unwrap(), b"intrus");
        assert!(root.join("Images/c.jpg").is_file());
        let unknown = apply(&plan, &[root.join("autre.jpg").to_string_lossy().into_owned()], &|_| {});
        assert_eq!(unknown.table[0].value, "0");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn undo_refuses_to_overwrite_and_keeps_non_empty_folders() {
        let root = scratch("tidy-undo");
        put(&root.join("a.jpg"), b"a");
        put(&root.join("b.jpg"), b"b");
        let plan = plan_of(&root, Mode::Type, false);
        let done = run_tidy(&plan);
        let selection = done.selection.unwrap();
        let undo: Undo = serde_json::from_str(&selection.context).unwrap();
        // Un autre fichier occupe maintenant la place d'origine de a.jpg, et un nouveau fichier est arrivé dans Images.
        put(&root.join("a.jpg"), b"occupant");
        put(&root.join("Images").join("nouveau.jpg"), b"n");
        let keys: Vec<String> = selection.rows.iter().map(|r| r.key.clone()).collect();
        let back = revert(&undo, &keys, &|_| {});
        assert_eq!((back.table[0].value.as_str(), back.table[1].value.as_str(), back.table[2].value.as_str()), ("1", "1", "0"));
        assert_eq!(fs::read(root.join("a.jpg")).unwrap(), b"occupant");
        assert!(root.join("Images/a.jpg").is_file() && root.join("Images/nouveau.jpg").is_file() && root.join("b.jpg").is_file());
        let unknown = revert(&undo, &["inconnu".into()], &|_| {});
        assert_eq!(unknown.table[0].value, "0");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn input_errors_and_actions_are_checked() {
        let root = scratch("tidy-input");
        put(&root.join("a.jpg"), b"a");
        let tool = FolderTidy;
        let run = |input: Input| tool.run(&input);
        assert!(run(Input::new()).is_err());
        assert!(run(Input::new().with("folder", root.join("inexistant").to_string_lossy().as_ref()).with("mode", "type")).is_err());
        assert!(run(Input::new().with("folder", root.to_string_lossy().as_ref()).with("mode", "hasard")).unwrap_err().to_string().contains("inconnu"));
        let root_of_disk = if cfg!(windows) { "C:\\" } else { "/" };
        assert!(run(Input::new().with("folder", root_of_disk).with("mode", "type")).unwrap_err().to_string().contains("racine"));
        let ok = run(Input::new().with("folder", root.to_string_lossy().as_ref()).with("mode", "type")).unwrap();
        let selection = ok.selection.unwrap();
        assert_eq!(selection.rows.len(), 1);
        assert!(selection.rows[0].checked);
        assert_eq!(selection.actions[0].id, "tidy");
        let call = |action: &str, keys: &[String], context: &str| tool.result_action(action, keys, context, &Input::new(), &|_| {});
        assert!(call("tidy", &[], &selection.context).is_err(), "rien de coché");
        assert!(call("tidy", &["x".into()], "pas du json").is_err());
        assert!(call("autre", &["x".into()], &selection.context).is_err());
        let filtered = run(Input::new().with("folder", root.to_string_lossy().as_ref()).with("mode", "type").with("extensions", "pdf")).unwrap();
        assert!(rows(&filtered).is_empty(), "le filtre d'extension s'applique");
        let _ = fs::remove_dir_all(&root);
    }


    #[test]
    fn the_english_tidy_up_names_folders_and_reasons_in_english() {
        use multitool_core::i18n::{with_lang, Lang};
        with_lang(Lang::En, || {
            let root = scratch("tidy-english");
            for name in ["film.mkv", "song.mp3", "prog.exe", "README", "cv.pdf"] {
                put(&root.join(name), name.as_bytes());
            }
            put(&root.join("Documents/old.txt"), b"x");
            put(&root.join("Documents/cv.pdf"), b"already there");
            let plan = plan_of(&root, Mode::Type, false);
            let folder = |n: &str| plan.items.iter().find(|p| p.old.ends_with(n)).unwrap().folder.clone();
            assert_eq!((folder("film.mkv"), folder("song.mp3"), folder("prog.exe"), folder("README")), ("Videos".into(), "Music".into(), "Programs".into(), "Other".into()));
            assert_eq!(plan_of(&root, Mode::Extension, false).items.iter().find(|p| p.old.ends_with("README")).unwrap().folder, "no extension");
            let preview = preview(&root, &plan, 5);
            assert_eq!(preview.table[0].label, "Files examined");
            assert_eq!(preview.table[2].label, "Already tidy");
            let selection = preview.selection.as_ref().unwrap();
            assert_eq!(selection.columns, ["File", "Will be moved to", "Size", "Current folder", "Status"]);
            let row = |name: &str| selection.rows.iter().find(|r| r.cells[0] == name).unwrap();
            assert_eq!(row("film.mkv").cells[4], "Ready");
            assert!(row("cv.pdf").cells[4].starts_with("Skipped: a file named “cv.pdf” already exists in “Documents”"), "{}", row("cv.pdf").cells[4]);
            assert_eq!(selection.actions[0].label, "Tidy the ticked files");
            let done = run_tidy(&plan);
            assert_eq!(done.table[0].label, "Files tidied");
            let tidied = done.selection.unwrap();
            assert_eq!(tidied.columns, ["File", "Moved to", "Original folder"]);
            assert_eq!(tidied.actions[0].label, "Put the ticked files back");
            // Retour : un fichier remis en place est dit en anglais, et un fichier disparu est refusé en anglais.
            let keys: Vec<String> = tidied.rows.iter().map(|r| r.key.clone()).collect();
            fs::remove_file(&keys[0]).unwrap();
            let undo: Undo = serde_json::from_str(&tidied.context).unwrap();
            let back = revert(&undo, &keys, &|_| {});
            let grid = back.grid.unwrap();
            assert_eq!(grid.columns, ["Result", "File", "Original folder"]);
            let results: Vec<&str> = grid.rows.iter().map(|r| r[0].as_str()).collect();
            assert!(results.contains(&"Put back") && results.contains(&"Skipped: is no longer where it was put"), "{results:?}");
            let none = FolderTidy.result_action("tidy", &[], "{}", &Input::new(), &|_| {}).unwrap_err().to_string();
            assert!(none.contains("Tick at least one file"), "{none}");
            let _ = fs::remove_dir_all(&root);
        });
    }
}
