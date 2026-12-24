//! « Rangement de dossier » : range les fichiers d'un dossier dans des sous-dossiers, par type (Images, Documents, Vidéos…),
//! par année ou mois de modification, ou par extension. On voit TOUJOURS l'aperçu avant : rien n'est déplacé tant que l'on
//! n'a pas cliqué sur le bouton, jamais un fichier existant n'est écrasé, et un second bouton remet tout à sa place.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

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
            "Rangement de dossier",
            "Range les fichiers d'un dossier (Téléchargements, Bureau…) dans des sous-dossiers par type, par année ou mois, ou par extension, après un aperçu. Rien n'est écrasé et le rangement s'annule.",
            "Fichiers",
        )
        .order(50)
    }

    fn fields(&self) -> Vec<Field> {
        vec![
            Field::folder("folder", "Dossier à ranger"),
            Field::select(
                "mode",
                "Ranger par",
                &[
                    ("type", "Type : Images, Documents, Vidéos, Musique, Archives, Programmes, Autres"),
                    ("year", "Année de modification : « 2026 »"),
                    ("month", "Mois de modification : « 2026-12 »"),
                    ("extension", "Extension : « jpg », « pdf »…"),
                ],
            )
            .default_value(json!("type")),
            Field::text("extensions", "Seulement ces extensions").placeholder("ex. jpg, png, pdf (vide = tous les fichiers)").optional(),
            Field::checkbox("recursive", "Inclure les fichiers des sous-dossiers (déconseillé pour un projet ou un logiciel : ses fichiers seraient déplacés)"),
        ]
    }

    fn run(&self, input: &Input) -> Result<Output, UtilityError> {
        self.run_with_progress(input, &|_| {})
    }

    fn run_with_progress(&self, input: &Input, progress: &dyn Fn(ProgressUpdate)) -> Result<Output, UtilityError> {
        let text = input.string("folder");
        let root = PathBuf::from(text.trim().trim_matches('"'));
        if text.trim().is_empty() || !root.is_dir() {
            return Err(UtilityError::InvalidInput("Choisissez un dossier existant.".into()));
        }
        if root.parent().is_none() {
            return Err(UtilityError::InvalidInput("Choisissez un dossier précis, pas la racine d'un disque.".into()));
        }
        let mode = Mode::from_id(&input.string("mode")).ok_or_else(|| UtilityError::InvalidInput("Mode de rangement inconnu.".into()))?;
        let extensions = parse_extensions(&input.string("extensions"));
        progress(ProgressUpdate::indeterminate("Lecture du dossier…"));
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
            return Err(UtilityError::InvalidInput("Cochez au moins un fichier.".into()));
        }
        let lost = |_| UtilityError::Failed("Le contexte est perdu : relancez l'aperçu.".into());
        match action {
            "tidy" => {
                let plan: Plan = serde_json::from_str(context).map_err(lost)?;
                Ok(apply(&plan, keys, progress))
            }
            "undo" => {
                let undo: Undo = serde_json::from_str(context).map_err(lost)?;
                Ok(revert(&undo, keys, progress))
            }
            other => Err(UtilityError::NotFound(format!("action « {other} »"))),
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

/// Famille d'un fichier d'après son extension (en minuscules, sans le point).
pub fn category(extension: &str) -> &'static str {
    const FAMILIES: [(&str, &[&str]); 6] = [
        ("Images", &["jpg", "jpeg", "png", "gif", "bmp", "webp", "tif", "tiff", "heic", "heif", "svg", "ico", "raw", "cr2", "nef", "arw", "dng"]),
        ("Documents", &["pdf", "doc", "docx", "odt", "rtf", "txt", "md", "xls", "xlsx", "ods", "csv", "ppt", "pptx", "odp", "epub", "mobi", "pages", "numbers", "key", "tex"]),
        ("Vidéos", &["mp4", "mkv", "avi", "mov", "wmv", "flv", "webm", "m4v", "mpg", "mpeg", "3gp"]),
        ("Musique", &["mp3", "wav", "flac", "aac", "ogg", "m4a", "wma", "opus", "aiff", "mid", "midi"]),
        ("Archives", &["zip", "rar", "7z", "tar", "gz", "bz2", "xz", "tgz", "iso"]),
        ("Programmes", &["exe", "msi", "dmg", "pkg", "deb", "rpm", "appimage", "apk", "bat", "sh", "ps1", "jar"]),
    ];
    FAMILIES.iter().find(|(_, extensions)| extensions.contains(&extension)).map_or("Autres", |(name, _)| name)
}

/// Nom de dossier tiré d'une extension : lettres et chiffres seulement, pour ne jamais produire un chemin invalide.
fn extension_folder(extension: &str) -> String {
    let clean: String = extension.chars().filter(|c| c.is_alphanumeric()).take(20).collect();
    if clean.is_empty() { "sans extension".into() } else { clean.to_lowercase() }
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

const ALREADY: &str = "déjà rangé";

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
            None => (String::new(), "date de modification illisible".to_string()),
            Some(folder) => (folder.clone(), String::new()),
        };
        let dir = root.join(&folder_name);
        let target = dir.join(&name);
        let problem = if !problem.is_empty() {
            problem
        } else if path.parent() == Some(dir.as_path()) {
            ALREADY.to_string()
        } else if fs::symlink_metadata(&target).is_ok() {
            format!("un fichier nommé « {name} » existe déjà dans « {folder_name} »")
        } else if !taken.insert(target.to_string_lossy().to_lowercase()) {
            format!("un autre fichier à ranger porte le même nom « {name} »")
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
    let mut selection = Selection::new(&format!("Aperçu du rangement de {}", root.display()), &["Fichier", "Sera rangé dans", "Taille", "Dossier actuel", "État"]);
    selection.empty_message = "Aucun fichier à ranger.".into();
    for p in plan.items.iter().filter(|p| p.problem != ALREADY) {
        let (name, current) = split_for_display(Path::new(&p.old));
        selection.push(
            p.old.clone(),
            vec![
                name,
                p.folder.clone(),
                format_size(p.size),
                current,
                if p.problem.is_empty() { "Prêt".into() } else { format!("Ignoré : {}", p.problem) },
            ],
            p.problem.is_empty(),
        );
    }
    selection.context = serde_json::to_string(plan).unwrap_or_default();
    selection.actions = vec![ResultAction::new("tidy", "Ranger les fichiers cochés")
        .selecting(1, None)
        .confirm("Déplacer {n} fichier(s) dans des sous-dossiers ? Aucun fichier existant ne sera écrasé, et un bouton permettra de tout remettre en place.")];
    Output::table(vec![
        ("Fichiers examinés", examined.to_string()),
        ("À ranger", ready.len().to_string()),
        ("Déjà rangés", already.to_string()),
        ("Ignorés (conflit de nom ou date illisible)", conflicts.to_string()),
        ("Cachés ou système, laissés en place", plan.ignored.to_string()),
        ("Dossiers qui seront créés", new_folders.len().to_string()),
    ])
    .with_selection(selection)
    .with_text("Vérifiez la colonne « Sera rangé dans » : rien n'est déplacé avant le clic sur le bouton. Les fichiers en conflit sont décochés. Les fichiers cachés (nom commençant par un point), desktop.ini et Thumbs.db ne sont jamais touchés. Les dates sont celles de la dernière modification, à l'heure de cet ordinateur.")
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
        progress(ProgressUpdate::new(index as f64 / keys.len() as f64, format!("Rangement : {} sur {}", index + 1, keys.len())));
        let verdict = (|| -> Result<String, String> {
            let p = plan.items.iter().find(|p| &p.old == key).ok_or("ne fait pas partie de l'aperçu")?;
            if !p.problem.is_empty() {
                return Err(p.problem.clone());
            }
            let old = Path::new(&p.old);
            let meta = fs::symlink_metadata(old).map_err(|_| "n'existe plus")?;
            if !meta.is_file() || is_link(&meta) {
                return Err("n'est plus un fichier ordinaire".into());
            }
            let target = Path::new(&p.target);
            // `rename` remplace en silence sous Unix : on refuse donc nous-mêmes d'écraser.
            if fs::symlink_metadata(target).is_ok() {
                return Err("ce nom existe déjà à destination".into());
            }
            if let Some(dir) = target.parent() {
                if !dir.exists() {
                    fs::create_dir_all(dir).map_err(|e| format!("dossier impossible à créer ({e})"))?;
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
    let mut selection = Selection::new("Fichiers rangés", &["Fichier", "Rangé dans", "Dossier d'origine"]);
    selection.empty_message = "Aucun fichier n'a pu être rangé.".into();
    for (from, to) in &moves {
        let (name, origin) = split_for_display(Path::new(from));
        let folder = Path::new(to).parent().and_then(|p| p.file_name()).map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        selection.push(to.clone(), vec![name, folder, origin], true);
    }
    let undo = Undo { moves: moves.clone(), created: created.clone() };
    selection.context = serde_json::to_string(&undo).unwrap_or_default();
    if !moves.is_empty() {
        selection.actions = vec![ResultAction::new("undo", "Remettre les fichiers cochés à leur place")
            .selecting(1, None)
            .confirm("Remettre {n} fichier(s) dans leur dossier d'origine ?")];
    }
    let mut out = Output::table(vec![("Fichiers rangés", moves.len().to_string()), ("Ignorés", problems.len().to_string()), ("Dossiers créés", created.len().to_string())]).with_selection(selection);
    if !problems.is_empty() {
        let mut grid = multitool_core::Grid::new(&["Fichier ignoré", "Raison"]);
        for (key, reason) in &problems {
            grid.push(vec![split_for_display(Path::new(key)).0, reason.clone()]);
        }
        out = out.with_grid(grid);
    }
    out.with_text("Le bouton ci-dessus remet les fichiers cochés dans leur dossier d'origine tant que cette fenêtre de résultat est affichée.")
}

/// Remet les fichiers cochés à leur place, sans jamais écraser, puis retire les dossiers créés qui sont redevenus vides.
fn revert(undo: &Undo, keys: &[String], progress: &dyn Fn(ProgressUpdate)) -> Output {
    let mut grid = multitool_core::Grid::new(&["Résultat", "Fichier", "Dossier d'origine"]);
    let (mut restored, mut skipped) = (0u64, 0u64);
    for (index, key) in keys.iter().enumerate() {
        progress(ProgressUpdate::new(index as f64 / keys.len() as f64, format!("Retour : {} sur {}", index + 1, keys.len())));
        let entry = undo.moves.iter().find(|(_, to)| to == key);
        let verdict = (|| -> Result<(), String> {
            let (from, to) = entry.ok_or("ne fait pas partie du rangement")?;
            let (from, to) = (Path::new(from), Path::new(to));
            let meta = fs::symlink_metadata(to).map_err(|_| "n'est plus là où il a été rangé")?;
            if !meta.is_file() || is_link(&meta) {
                return Err("n'est plus un fichier ordinaire".into());
            }
            if fs::symlink_metadata(from).is_ok() {
                return Err("un fichier de ce nom existe déjà à l'emplacement d'origine".into());
            }
            if let Some(dir) = from.parent() {
                fs::create_dir_all(dir).map_err(|e| format!("dossier d'origine impossible à recréer ({e})"))?;
            }
            fs::rename(to, from).map_err(|e| e.to_string())
        })();
        let (name, origin) = entry.map_or_else(|| (split_for_display(Path::new(key)).0, String::new()), |(from, _)| split_for_display(Path::new(from)));
        match verdict {
            Ok(()) => {
                restored += 1;
                grid.push(vec!["Remis en place".into(), name, origin]);
            }
            Err(reason) => {
                skipped += 1;
                grid.push(vec![format!("Ignoré : {reason}"), name, origin]);
            }
        }
    }
    // Les dossiers les plus profonds d'abord ; `remove_dir` refuse un dossier qui n'est pas vide.
    let mut created = undo.created.clone();
    created.sort_by_key(|dir| std::cmp::Reverse(dir.len()));
    let removed = created.iter().filter(|dir| fs::remove_dir(dir).is_ok()).count();
    Output::table(vec![("Remis en place", restored.to_string()), ("Ignorés", skipped.to_string()), ("Dossiers vides supprimés", removed.to_string())]).with_grid(grid)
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
}
