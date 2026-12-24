//! « Renommage en masse » : renomme d'un coup les fichiers d'un dossier (remplacer un texte, ajouter un préfixe ou un suffixe,
//! numéroter, minuscules/majuscules, nettoyer les accents et espaces). On voit TOUJOURS l'aperçu avant : rien n'est renommé tant
//! que l'on n'a pas cliqué sur le bouton, et jamais un fichier existant n'est écrasé.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use multitool_core::{
    Field, Input, Output, ProgressUpdate, ResultAction, Selection, Utility, UtilityError, UtilityInfo,
};
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::walk::{is_link, split_for_display, walk_files, Limits};

pub struct BulkRename;

/// Au-delà, l'aperçu serait inutilisable (et une erreur de saisie coûterait cher).
const MAX_FILES: usize = 5000;

impl Utility for BulkRename {
    fn info(&self) -> UtilityInfo {
        UtilityInfo::new(
            "bulk_rename",
            "Renommage en masse",
            "Renomme d'un coup les fichiers d'un dossier (remplacer un texte, préfixe, suffixe, numérotation, minuscules, nettoyage) après un aperçu. Rien n'est écrasé.",
            "Fichiers",
        )
        .order(40)
    }

    fn fields(&self) -> Vec<Field> {
        vec![
            Field::folder("folder", "Dossier"),
            Field::select(
                "mode",
                "Transformation",
                &[
                    ("replace", "Remplacer un texte par un autre"),
                    ("prefix", "Ajouter un préfixe"),
                    ("suffix", "Ajouter un suffixe (avant l'extension)"),
                    ("number", "Numéroter : « nom 001, nom 002… »"),
                    ("lower", "Tout en minuscules"),
                    ("upper", "Tout en majuscules"),
                    ("clean", "Nettoyer : sans accents, espaces remplacés par « _ »"),
                ],
            )
            .default_value(json!("replace")),
            Field::text("text", "Texte (à chercher, préfixe, suffixe ou nom de base selon la transformation)").optional(),
            Field::text("with", "Remplacer par (transformation « Remplacer »)").optional(),
            Field::text("extensions", "Seulement ces extensions").placeholder("ex. jpg, png (vide = tous les fichiers)").optional(),
            Field::checkbox("recursive", "Inclure les sous-dossiers"),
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
        let mode = Mode::from_id(&input.string("mode")).ok_or_else(|| UtilityError::InvalidInput("Transformation inconnue.".into()))?;
        let (text, with) = (input.string("text"), input.string("with"));
        mode.check(&text)?;
        let extensions = parse_extensions(&input.string("extensions"));
        progress(ProgressUpdate::indeterminate("Lecture du dossier…"));
        let files = list_files(&root, input.bool("recursive"), &extensions)?;
        let plan = make_plan(&files, mode, &text, &with);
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
        if action != "rename" {
            return Err(UtilityError::NotFound(format!("action « {action} »")));
        }
        if keys.is_empty() {
            return Err(UtilityError::InvalidInput("Cochez au moins un fichier à renommer.".into()));
        }
        let plan: Vec<Planned> = serde_json::from_str(context)
            .map_err(|_| UtilityError::Failed("Le contexte est perdu : relancez l'aperçu.".into()))?;
        Ok(apply(&plan, keys, progress))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Replace,
    Prefix,
    Suffix,
    Number,
    Lower,
    Upper,
    Clean,
}

impl Mode {
    /// Transformation désignée par un identifiant de la liste déroulante.
    fn from_id(id: &str) -> Option<Self> {
        Some(match id {
            "replace" => Self::Replace,
            "prefix" => Self::Prefix,
            "suffix" => Self::Suffix,
            "number" => Self::Number,
            "lower" => Self::Lower,
            "upper" => Self::Upper,
            "clean" => Self::Clean,
            _ => return None,
        })
    }

    /// Les transformations qui ont besoin d'un texte le réclament avant de lister quoi que ce soit.
    fn check(self, text: &str) -> Result<(), UtilityError> {
        let needs_text = matches!(self, Self::Replace | Self::Prefix | Self::Suffix | Self::Number);
        if needs_text && text.is_empty() {
            return Err(UtilityError::InvalidInput(match self {
                Self::Replace => "Saisissez le texte à chercher dans les noms.".into(),
                Self::Number => "Saisissez le nom de base de la numérotation (ex. Vacances).".into(),
                _ => "Saisissez le texte à ajouter.".into(),
            }));
        }
        Ok(())
    }
}

/// Extensions saisies (séparées par virgule, point-virgule ou espace), en minuscules et sans point.
pub(super) fn parse_extensions(text: &str) -> HashSet<String> {
    text.split([',', ';', ' ']).map(|e| e.trim().trim_start_matches('.').to_lowercase()).filter(|e| !e.is_empty()).collect()
}

/// Fichiers à traiter (jamais de dossier ni de lien), triés par chemin pour une numérotation stable.
pub(super) fn list_files(root: &Path, recursive: bool, extensions: &HashSet<String>) -> Result<Vec<PathBuf>, UtilityError> {
    let wanted = |path: &Path| {
        extensions.is_empty() || path.extension().is_some_and(|e| extensions.contains(&e.to_string_lossy().to_lowercase()))
    };
    let mut files = Vec::new();
    if recursive {
        walk_files(root, &Limits::default(), |path, _, _| {
            if wanted(path) {
                files.push(path.to_path_buf());
            }
        }, |_| {});
    } else {
        for entry in fs::read_dir(root).map_err(|e| UtilityError::Failed(format!("Dossier illisible : {e}")))?.flatten() {
            let path = entry.path();
            if fs::symlink_metadata(&path).is_ok_and(|m| m.is_file() && !is_link(&m)) && wanted(&path) {
                files.push(path);
            }
        }
    }
    files.sort();
    if files.len() > MAX_FILES {
        return Err(UtilityError::InvalidInput(format!(
            "{} fichiers : trop pour un aperçu fiable (limite {MAX_FILES}). Filtrez par extension ou choisissez un sous-dossier.",
            files.len()
        )));
    }
    Ok(files)
}

/// Une ligne de l'aperçu, conservée dans le contexte pour que le clic applique exactement ce qui a été montré.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Planned {
    /// Chemin actuel complet.
    pub old: String,
    /// Nouveau nom (sans dossier).
    pub new_name: String,
    /// Raison pour laquelle on ne renommera pas (vide : renommage possible).
    pub problem: String,
}

/// Calcule le nouveau nom de chaque fichier et marque ceux qui ne seront pas renommés (inchangé, nom invalide, conflit).
pub fn make_plan(files: &[PathBuf], mode: Mode, text: &str, with: &str) -> Vec<Planned> {
    // La numérotation se fait dossier par dossier : « 001 » recommence dans chaque sous-dossier.
    let mut counters: BTreeMap<PathBuf, usize> = BTreeMap::new();
    let mut totals: BTreeMap<PathBuf, usize> = BTreeMap::new();
    for file in files {
        *totals.entry(file.parent().unwrap_or(Path::new("")).to_path_buf()).or_default() += 1;
    }
    let mut plan: Vec<Planned> = files
        .iter()
        .map(|file| {
            let name = file.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            let (stem, ext) = split_name(&name);
            let folder = file.parent().unwrap_or(Path::new("")).to_path_buf();
            let new_name = match mode {
                Mode::Replace => format!("{}{ext}", stem.replace(text, with)),
                Mode::Prefix => format!("{text}{name}"),
                Mode::Suffix => format!("{stem}{text}{ext}"),
                Mode::Number => {
                    let counter = counters.entry(folder.clone()).or_default();
                    *counter += 1;
                    let width = totals[&folder].to_string().len().max(3);
                    format!("{text} {:0width$}{ext}", counter)
                }
                Mode::Lower => format!("{}{}", stem.to_lowercase(), ext.to_lowercase()),
                Mode::Upper => format!("{}{}", stem.to_uppercase(), ext.to_uppercase()),
                Mode::Clean => format!("{}{ext}", clean(stem)),
            };
            Planned { old: file.to_string_lossy().into_owned(), new_name, problem: String::new() }
        })
        .collect();
    mark_problems(&mut plan);
    plan
}

/// « photo.final.jpg » → (« photo.final », « .jpg ») ; un nom caché comme « .bashrc » n'a pas d'extension.
fn split_name(name: &str) -> (&str, &str) {
    match name.rfind('.') {
        Some(at) if at > 0 => (&name[..at], &name[at..]),
        _ => (name, ""),
    }
}

/// Retire les accents (lettres françaises et courantes), remplace espaces et caractères interdits par « _ ».
fn clean(stem: &str) -> String {
    let mut out = String::new();
    for c in stem.chars() {
        let mapped = match c {
            'à' | 'â' | 'ä' | 'á' | 'ã' | 'å' => "a",
            'À' | 'Â' | 'Ä' | 'Á' | 'Ã' | 'Å' => "A",
            'ç' => "c",
            'Ç' => "C",
            'é' | 'è' | 'ê' | 'ë' => "e",
            'É' | 'È' | 'Ê' | 'Ë' => "E",
            'î' | 'ï' | 'í' | 'ì' => "i",
            'Î' | 'Ï' | 'Í' | 'Ì' => "I",
            'ñ' => "n",
            'Ñ' => "N",
            'ô' | 'ö' | 'ó' | 'ò' | 'õ' => "o",
            'Ô' | 'Ö' | 'Ó' | 'Ò' | 'Õ' => "O",
            'ù' | 'û' | 'ü' | 'ú' => "u",
            'Ù' | 'Û' | 'Ü' | 'Ú' => "U",
            'ÿ' | 'ý' => "y",
            'œ' => "oe",
            'Œ' => "OE",
            'æ' => "ae",
            'Æ' => "AE",
            ' ' | '\t' => "_",
            c if FORBIDDEN.contains(&c) => "_",
            _ => {
                out.push(c);
                continue;
            }
        };
        out.push_str(mapped);
    }
    out
}

/// Caractères qu'un nom de fichier ne peut pas contenir (Windows est le plus strict ; les autres systèmes suivent par prudence).
const FORBIDDEN: [char; 9] = ['<', '>', ':', '"', '/', '\\', '|', '?', '*'];

/// Un nom est refusé s'il est vide, trop long, contient un caractère interdit, finit par un point ou une espace.
pub fn invalid_name(name: &str) -> Option<&'static str> {
    if name.is_empty() || name == "." || name == ".." {
        Some("nom vide")
    } else if name.len() > 255 {
        Some("nom trop long")
    } else if name.chars().any(|c| FORBIDDEN.contains(&c) || c.is_control()) {
        Some("caractère interdit")
    } else if name.ends_with('.') || name.ends_with(' ') {
        Some("finit par un point ou une espace")
    } else {
        None
    }
}

/// Repère ce qui ne sera pas renommé : nom invalide, identique, déjà pris, ou visé deux fois.
fn mark_problems(plan: &mut [Planned]) {
    let existing: HashSet<PathBuf> = plan.iter().map(|p| PathBuf::from(&p.old)).collect();
    let mut targets: BTreeMap<PathBuf, usize> = BTreeMap::new();
    for p in plan.iter() {
        *targets.entry(target_of(p)).or_default() += 1;
    }
    for p in plan.iter_mut() {
        let old = PathBuf::from(&p.old);
        let target = target_of(p);
        p.problem = if let Some(why) = invalid_name(&p.new_name) {
            why.into()
        } else if target == old {
            "inchangé".into()
        } else if targets[&target] > 1 {
            "plusieurs fichiers auraient le même nom".into()
        } else if (target.exists() && !existing.contains(&target)) || (existing.contains(&target) && target != old) {
            // Une cible déjà occupée l'est aussi quand c'est un autre fichier de la liste (échange de noms) : on refuse.
            "ce nom existe déjà".into()
        } else {
            String::new()
        };
    }
}

/// Chemin complet du fichier une fois renommé (même dossier, nouveau nom).
fn target_of(p: &Planned) -> PathBuf {
    Path::new(&p.old).with_file_name(&p.new_name)
}

/// Aperçu : récapitulatif et tableau à cocher (anciens et nouveaux noms) avec le bouton de renommage.
fn preview(root: &Path, plan: &[Planned], examined: usize) -> Output {
    let ready = plan.iter().filter(|p| p.problem.is_empty()).count();
    let unchanged = plan.iter().filter(|p| p.problem == "inchangé").count();
    let conflicts = plan.len() - ready - unchanged;
    let mut selection = Selection::new(&format!("Aperçu du renommage dans {}", root.display()), &["Ancien nom", "Nouveau nom", "Dossier", "État"]);
    selection.empty_message = "Aucun fichier ne correspond.".into();
    for p in plan.iter().filter(|p| p.problem != "inchangé") {
        let (old_name, folder) = split_for_display(Path::new(&p.old));
        selection.push(
            p.old.clone(),
            vec![old_name, p.new_name.clone(), folder, if p.problem.is_empty() { "Prêt".into() } else { format!("Ignoré : {}", p.problem) }],
            p.problem.is_empty(),
        );
    }
    selection.context = serde_json::to_string(plan).unwrap_or_default();
    selection.actions = vec![ResultAction::new("rename", "Renommer les fichiers cochés")
        .selecting(1, None)
        .confirm("Renommer {n} fichier(s) ? Aucun fichier existant ne sera écrasé.")];
    Output::table(vec![
        ("Fichiers examinés", examined.to_string()),
        ("Prêts à renommer", ready.to_string()),
        ("Inchangés", unchanged.to_string()),
        ("Ignorés (conflit ou nom invalide)", conflicts.to_string()),
    ])
    .with_selection(selection)
    .with_text("Vérifiez la colonne « Nouveau nom » : rien n'est renommé avant le clic sur le bouton. Les lignes en conflit sont décochées et ne seront pas renommées. Les noms sont modifiés tels que listés ; l'extension n'est jamais changée, sauf mise en minuscules ou majuscules.")
}

/// Applique le plan montré : revérifie chaque fichier au moment du clic (il a pu changer entre-temps).
fn apply(plan: &[Planned], keys: &[String], progress: &dyn Fn(ProgressUpdate)) -> Output {
    let mut grid = multitool_core::Grid::new(&["Résultat", "Ancien nom", "Nouveau nom"]);
    let (mut done, mut skipped) = (0u64, 0u64);
    for (index, key) in keys.iter().enumerate() {
        progress(ProgressUpdate::new(index as f64 / keys.len() as f64, format!("Renommage : {} sur {}", index + 1, keys.len())));
        let verdict = (|| -> Result<(), String> {
            let p = plan.iter().find(|p| &p.old == key).ok_or("ne fait pas partie de l'aperçu")?;
            if !p.problem.is_empty() {
                return Err(p.problem.clone());
            }
            let old = Path::new(&p.old);
            let meta = fs::symlink_metadata(old).map_err(|_| "n'existe plus")?;
            if !meta.is_file() || is_link(&meta) {
                return Err("n'est plus un fichier ordinaire".into());
            }
            let target = target_of(p);
            // Dernier garde-fou contre l'écrasement : `rename` remplace en silence sous Unix, on refuse donc nous-mêmes.
            if fs::symlink_metadata(&target).is_ok() {
                return Err("ce nom existe déjà".into());
            }
            fs::rename(old, &target).map_err(|e| e.to_string())
        })();
        let name = |s: &str| split_for_display(Path::new(s)).0;
        let new_name = plan.iter().find(|p| &p.old == key).map(|p| p.new_name.clone()).unwrap_or_default();
        match verdict {
            Ok(()) => {
                done += 1;
                grid.push(vec!["Renommé".into(), name(key), new_name]);
            }
            Err(reason) => {
                skipped += 1;
                grid.push(vec![format!("Ignoré : {reason}"), name(key), new_name]);
            }
        }
    }
    Output::table(vec![("Renommés", done.to_string()), ("Ignorés", skipped.to_string())])
        .with_grid(grid)
        .with_text("Pour revenir en arrière, relancez l'outil avec la transformation inverse (la colonne « Ancien nom » ci-dessus garde la trace).")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::modules::disk_tools::walk::testing::{put, scratch};

    fn names(plan: &[Planned]) -> Vec<String> {
        plan.iter().map(|p| p.new_name.clone()).collect()
    }

    fn paths(names: &[&str]) -> Vec<PathBuf> {
        names.iter().map(|n| PathBuf::from("/zz-inexistant").join(n)).collect()
    }

    #[test]
    fn each_transformation_builds_the_expected_name() {
        let files = paths(&["Été 2020.JPG", "notes.final.txt"]);
        assert_eq!(names(&make_plan(&files, Mode::Replace, "2020", "2021")), ["Été 2021.JPG", "notes.final.txt"]);
        assert_eq!(names(&make_plan(&files, Mode::Prefix, "a_", "")), ["a_Été 2020.JPG", "a_notes.final.txt"]);
        assert_eq!(names(&make_plan(&files, Mode::Suffix, "_v2", "")), ["Été 2020_v2.JPG", "notes.final_v2.txt"]);
        assert_eq!(names(&make_plan(&files, Mode::Number, "Doc", "")), ["Doc 001.JPG", "Doc 002.txt"]);
        assert_eq!(names(&make_plan(&files, Mode::Lower, "", "")), ["été 2020.jpg", "notes.final.txt"]);
        assert_eq!(names(&make_plan(&files, Mode::Upper, "", "")), ["ÉTÉ 2020.JPG", "NOTES.FINAL.TXT"]);
        assert_eq!(names(&make_plan(&files, Mode::Clean, "", "")), ["Ete_2020.JPG", "notes.final.txt"]);
    }

    #[test]
    fn invalid_duplicate_and_unchanged_names_are_flagged() {
        let files = paths(&["a.txt", "b.txt", "c.txt"]);
        let plan = make_plan(&files, Mode::Replace, "b", "a"); // b.txt -> a.txt : déjà dans la liste
        assert_eq!(plan[1].problem, "plusieurs fichiers auraient le même nom");
        assert_eq!(plan[0].problem, "inchangé");
        let same = make_plan(&paths(&["x1.txt", "x2.txt"]), Mode::Replace, "1", "");
        assert_eq!(same[0].new_name, "x.txt");
        let clash = make_plan(&paths(&["x1.txt", "x.txt"]), Mode::Replace, "1", "2");
        assert_eq!(clash[0].problem, "", "x2.txt est libre");
        let twice = make_plan(&paths(&["x1.txt", "y1.txt"]), Mode::Replace, "1", "9");
        assert!(twice.iter().all(|p| p.problem.is_empty()));
        let double = make_plan(&paths(&["a1.txt", "a1.TXT"]), Mode::Lower, "", "");
        assert_eq!(double[0].new_name, double[1].new_name);
        assert_eq!(double[1].problem, "plusieurs fichiers auraient le même nom");
        assert_eq!(make_plan(&paths(&["a.txt"]), Mode::Replace, "a", "/")[0].problem, "caractère interdit");
        assert_eq!(make_plan(&paths(&["a.txt"]), Mode::Prefix, "x ", "")[0].problem, "");
        assert_eq!(invalid_name(""), Some("nom vide"));
        assert_eq!(invalid_name("a."), Some("finit par un point ou une espace"));
        assert_eq!(invalid_name(&"a".repeat(300)), Some("nom trop long"));
    }

    #[test]
    fn numbering_restarts_in_each_folder() {
        let files = vec![PathBuf::from("/zz/a/x.jpg"), PathBuf::from("/zz/a/y.jpg"), PathBuf::from("/zz/b/z.jpg")];
        assert_eq!(names(&make_plan(&files, Mode::Number, "P", "")), ["P 001.jpg", "P 002.jpg", "P 001.jpg"]);
    }

    #[test]
    fn preview_then_rename_works_and_never_overwrites() {
        let dir = scratch("rename");
        put(&dir.join("photo 1.jpg"), b"1");
        put(&dir.join("photo 2.jpg"), b"2");
        put(&dir.join("notes.txt"), b"n");
        put(&dir.join("photo_1.jpg"), b"occupe");
        let input = Input::new()
            .with("folder", dir.to_string_lossy().as_ref())
            .with("mode", "clean")
            .with("extensions", ".JPG");
        let output = BulkRename.run(&input).unwrap();
        let selection = output.selection.unwrap();
        // « photo 1.jpg » viserait « photo_1.jpg », déjà là : ignoré, décoché ; « photo 2.jpg » est prêt ; le .txt est filtré.
        assert_eq!(selection.rows.len(), 2);
        let row = |name: &str| selection.rows.iter().find(|r| r.cells[0] == name).unwrap();
        assert!(!row("photo 1.jpg").checked && row("photo 1.jpg").cells[3].starts_with("Ignoré"));
        assert!(row("photo 2.jpg").checked);
        let keys: Vec<String> = selection.rows.iter().map(|r| r.key.clone()).collect();
        let result = BulkRename.result_action("rename", &keys, &selection.context, &input, &|_| {}).unwrap();
        assert_eq!(result.table[0].value, "1");
        assert_eq!(result.table[1].value, "1");
        assert!(dir.join("photo_2.jpg").exists() && !dir.join("photo 2.jpg").exists());
        assert_eq!(fs::read(dir.join("photo_1.jpg")).unwrap(), b"occupe", "rien n'est écrasé");
        assert!(dir.join("photo 1.jpg").exists() && dir.join("notes.txt").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_file_that_changed_after_the_preview_is_not_touched() {
        let dir = scratch("rename-late");
        put(&dir.join("a b.txt"), b"1");
        let input = Input::new().with("folder", dir.to_string_lossy().as_ref()).with("mode", "clean");
        let selection = BulkRename.run(&input).unwrap().selection.unwrap();
        put(&dir.join("a_b.txt"), b"apparu entre-temps");
        let keys = vec![selection.rows[0].key.clone()];
        let result = BulkRename.result_action("rename", &keys, &selection.context, &input, &|_| {}).unwrap();
        assert_eq!(result.table[0].value, "0");
        assert!(result.grid.unwrap().rows[0][0].contains("existe déjà"));
        fs::remove_file(dir.join("a b.txt")).unwrap();
        let result = BulkRename.result_action("rename", &keys, &selection.context, &input, &|_| {}).unwrap();
        assert!(result.grid.unwrap().rows[0][0].contains("n'existe plus"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn recursion_filters_and_input_errors() {
        let dir = scratch("rename-rec");
        put(&dir.join("x/un.txt"), b"1");
        put(&dir.join("deux.txt"), b"2");
        let flat = Input::new().with("folder", dir.to_string_lossy().as_ref()).with("mode", "prefix").with("text", "p_");
        assert_eq!(BulkRename.run(&flat).unwrap().selection.unwrap().rows.len(), 1);
        let deep = flat.clone().with("recursive", true);
        assert_eq!(BulkRename.run(&deep).unwrap().selection.unwrap().rows.len(), 2);
        assert!(BulkRename.run(&Input::new().with("folder", dir.to_string_lossy().as_ref()).with("mode", "replace")).is_err()); // texte manquant
        assert!(BulkRename.run(&Input::new().with("folder", "/zz-inexistant").with("mode", "lower")).is_err());
        assert!(BulkRename.run(&flat.clone().with("mode", "autre")).is_err());
        assert!(BulkRename.result_action("rename", &[], "[]", &flat, &|_| {}).is_err());
        assert!(BulkRename.result_action("rename", &["x".into()], "pas du json", &flat, &|_| {}).is_err());
        assert!(BulkRename.result_action("autre", &["x".into()], "[]", &flat, &|_| {}).is_err());
        let _ = fs::remove_dir_all(&dir);
    }
}
