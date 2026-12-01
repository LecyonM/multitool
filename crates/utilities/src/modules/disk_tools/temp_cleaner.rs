//! « Nettoyeur de fichiers temporaires » : liste les emplacements de fichiers temporaires et de caches
//! (avec leur poids) et supprime ceux qu'on coche.
//!
//! Sécurité : les emplacements sont **fixés par le logiciel** (aucun chemin n'est saisi ni renvoyé par
//! l'interface : elle ne renvoie que l'identifiant d'un emplacement connu), seuls des fichiers
//! ordinaires sont supprimés, jamais ceux modifiés récemment (programmes en cours d'utilisation),
//! et jamais l'emplacement lui-même.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use multitool_core::{
    format_size, Field, Grid, Input, Output, ProgressUpdate, ResultAction, Selection, Utility,
    UtilityError, UtilityInfo,
};
use serde_json::json;

use super::walk::{home_dir, is_link, walk_files, Limits};

#[derive(Debug, Clone)]
pub struct Location {
    pub id: String,
    pub label: String,
    pub note: String,
    pub paths: Vec<PathBuf>,
    /// Coché d'office dans la liste.
    pub default_checked: bool,
}

pub struct TempCleaner {
    locations: Vec<Location>,
}

impl TempCleaner {
    pub fn real() -> Self {
        Self { locations: system_locations() }
    }

    #[cfg(test)]
    pub fn with_locations(locations: Vec<Location>) -> Self {
        Self { locations }
    }
}

impl Utility for TempCleaner {
    fn info(&self) -> UtilityInfo {
        UtilityInfo::new(
            "temp_cleaner",
            "Nettoyeur de fichiers temporaires",
            "Liste les fichiers temporaires et les caches qui prennent de la place, et supprime ceux que vous cochez.",
            "Fichiers",
        )
    }

    fn fields(&self) -> Vec<Field> {
        vec![Field::number("hours", "Ignorer les fichiers modifiés depuis moins de (heures)")
            .range(0.0, 720.0)
            .default_value(json!(24))]
    }

    fn run(&self, input: &Input) -> Result<Output, UtilityError> {
        self.run_with_progress(input, &|_| {})
    }

    fn run_with_progress(
        &self,
        input: &Input,
        progress: &dyn Fn(ProgressUpdate),
    ) -> Result<Output, UtilityError> {
        let hours = hours_of(input);
        Ok(self.scan_output(hours, progress))
    }

    fn result_action(
        &self,
        action: &str,
        keys: &[String],
        context: &str,
        _input: &Input,
        progress: &dyn Fn(ProgressUpdate),
    ) -> Result<Output, UtilityError> {
        let hours: f64 = context.parse().unwrap_or(24.0);
        match action {
            "rescan" => Ok(self.scan_output(hours, progress)),
            "clean" => {
                if keys.is_empty() {
                    return Err(UtilityError::InvalidInput("Cochez au moins un emplacement.".into()));
                }
                Ok(self.clean_output(keys, hours, progress))
            }
            other => Err(UtilityError::NotFound(format!("action « {other} »"))),
        }
    }
}

fn hours_of(input: &Input) -> f64 {
    input.number("hours").unwrap_or(24.0).clamp(0.0, 720.0)
}

impl TempCleaner {
    fn scan_output(&self, hours: f64, progress: &dyn Fn(ProgressUpdate)) -> Output {
        let mut selection = Selection::new("Fichiers temporaires et caches", &["Emplacement", "Fichiers", "Taille", "À savoir"]);
        selection.context = hours.to_string();
        selection.empty_message = "Aucun emplacement connu sur ce système.".into();
        let (mut total_files, mut total_size) = (0u64, 0u64);
        for (index, location) in self.locations.iter().enumerate() {
            progress(ProgressUpdate::new(
                index as f64 / self.locations.len().max(1) as f64,
                format!("Analyse : {}", location.label),
            ));
            let found = measure(location, hours);
            if found.files == 0 {
                continue;
            }
            total_files += found.files;
            total_size += found.size;
            selection.push(
                location.id.clone(),
                vec![location.label.clone(), found.files.to_string(), format_size(found.size), location.note.clone()],
                location.default_checked,
            );
        }
        selection.actions = vec![
            ResultAction::new("clean", "Supprimer définitivement la sélection")
                .danger()
                .selecting(1, None)
                .confirm("Supprimer définitivement les fichiers temporaires de {n} emplacement(s) ? Ils ne passent pas par la corbeille. Fermez d'abord les navigateurs dont vous videz le cache."),
            ResultAction::new("rescan", "Analyser de nouveau"),
        ];
        let mut text = String::from("Seuls les fichiers non modifiés depuis le délai indiqué sont concernés : ceux utilisés en ce moment par un programme sont laissés tranquilles. Vider un cache de navigateur est sans danger mais les pages se rechargeront plus lentement la première fois.");
        if selection.rows.is_empty() {
            text = "Rien à nettoyer : aucun fichier temporaire assez ancien n'a été trouvé.".into();
        }
        Output::table(vec![
            ("Emplacements concernés", selection.rows.len().to_string()),
            ("Fichiers", total_files.to_string()),
            ("Espace récupérable", format_size(total_size)),
        ])
        .with_selection(selection)
        .with_text(text)
    }

    fn clean_output(&self, keys: &[String], hours: f64, progress: &dyn Fn(ProgressUpdate)) -> Output {
        let mut grid = Grid::new(&["Emplacement", "Supprimés", "Ignorés", "Espace libéré"]);
        let (mut deleted, mut skipped, mut freed) = (0u64, 0u64, 0u64);
        for (index, key) in keys.iter().enumerate() {
            let Some(location) = self.locations.iter().find(|l| &l.id == key) else {
                grid.push(vec![key.clone(), "0".into(), "emplacement inconnu : refusé".into(), String::new()]);
                continue;
            };
            progress(ProgressUpdate::new(
                index as f64 / keys.len() as f64,
                format!("Nettoyage : {}", location.label),
            ));
            let result = clean(location, hours);
            deleted += result.deleted;
            skipped += result.skipped;
            freed += result.freed;
            grid.push(vec![
                location.label.clone(),
                result.deleted.to_string(),
                result.skipped.to_string(),
                format_size(result.freed),
            ]);
        }
        Output::table(vec![
            ("Fichiers supprimés", deleted.to_string()),
            ("Fichiers ignorés", skipped.to_string()),
            ("Espace libéré", format_size(freed)),
        ])
        .with_grid(grid)
        .with_text("« Ignorés » = fichiers utilisés par un programme ou protégés (certains dossiers Windows demandent de lancer Multitool en administrateur). Cliquez sur « Analyser de nouveau » pour vérifier.")
    }
}

#[derive(Default)]
struct Found {
    files: u64,
    size: u64,
}

fn old_enough(meta: &fs::Metadata, hours: f64) -> bool {
    let limit = Duration::from_secs_f64(hours * 3600.0);
    meta.modified()
        .ok()
        .and_then(|time| SystemTime::now().duration_since(time).ok())
        .is_some_and(|age| age >= limit)
}

fn measure(location: &Location, hours: f64) -> Found {
    let mut found = Found::default();
    for root in &location.paths {
        walk_files(
            root,
            &Limits::default(),
            |_, size, meta| {
                if old_enough(meta, hours) {
                    found.files += 1;
                    found.size += size;
                }
            },
            |_| {},
        );
    }
    found
}

#[derive(Default)]
struct Cleaned {
    deleted: u64,
    skipped: u64,
    freed: u64,
}

fn clean(location: &Location, hours: f64) -> Cleaned {
    let mut result = Cleaned::default();
    for root in &location.paths {
        if root.components().count() < 2 || !root.is_dir() {
            continue; // garde-fou : jamais une racine de disque
        }
        let mut files: Vec<(PathBuf, u64)> = Vec::new();
        walk_files(
            root,
            &Limits::default(),
            |path, size, meta| {
                if old_enough(meta, hours) {
                    files.push((path.to_path_buf(), size));
                } else {
                    result.skipped += 1;
                }
            },
            |_| {},
        );
        for (path, size) in files {
            // Revérifié au moment de supprimer : toujours un fichier ordinaire, pas un lien.
            let regular = fs::symlink_metadata(&path).is_ok_and(|m| m.is_file() && !is_link(&m));
            if regular && fs::remove_file(&path).is_ok() {
                result.deleted += 1;
                result.freed += size;
            } else {
                result.skipped += 1;
            }
        }
        remove_empty_dirs(root);
    }
    result
}

/// Supprime les sous-dossiers devenus vides (jamais `root` lui-même ; `remove_dir` refuse un dossier non vide).
fn remove_empty_dirs(dir: &Path) {
    let Ok(entries) = fs::read_dir(dir) else { return };
    for entry in entries.flatten() {
        let path = entry.path();
        if fs::symlink_metadata(&path).is_ok_and(|m| m.is_dir() && !is_link(&m)) {
            remove_empty_dirs(&path);
            let _ = fs::remove_dir(&path);
        }
    }
}

fn location(id: &str, label: &str, note: &str, paths: Vec<PathBuf>, checked: bool) -> Location {
    Location {
        id: id.into(),
        label: label.into(),
        note: note.into(),
        paths: paths.into_iter().filter(|p| p.is_dir()).collect(),
        default_checked: checked,
    }
}

fn env_path(name: &str) -> Option<PathBuf> {
    std::env::var_os(name).filter(|v| !v.is_empty()).map(PathBuf::from)
}

/// Emplacements connus du système courant.
fn system_locations() -> Vec<Location> {
    let mut list: Vec<Location> = Vec::new();
    let home = home_dir();
    if cfg!(windows) {
        let local = env_path("LOCALAPPDATA");
        let under = |tail: &str| local.as_ref().map(|p| p.join(tail)).into_iter().collect::<Vec<_>>();
        list.push(location("user_temp", "Fichiers temporaires de l'utilisateur", "", env_path("TEMP").into_iter().collect(), true));
        list.push(location("windows_temp", "Fichiers temporaires de Windows", "droits administrateur conseillés", env_path("WINDIR").map(|p| p.join("Temp")).into_iter().collect(), true));
        list.push(location("thumbnails", "Cache des miniatures", "se reconstruit tout seul", under(r"Microsoft\Windows\Explorer"), true));
        list.push(location("inet_cache", "Cache internet de Windows", "", under(r"Microsoft\Windows\INetCache"), true));
        list.push(location("crash", "Rapports d'erreurs et vidages mémoire", "", [under("CrashDumps"), under(r"Microsoft\Windows\WER")].concat(), true));
        list.push(location("chrome_cache", "Cache de Google Chrome", "fermez Chrome avant", under(r"Google\Chrome\User Data\Default\Cache"), false));
        list.push(location("edge_cache", "Cache de Microsoft Edge", "fermez Edge avant", under(r"Microsoft\Edge\User Data\Default\Cache"), false));
        let firefox: Vec<PathBuf> = local
            .as_ref()
            .map(|p| p.join(r"Mozilla\Firefox\Profiles"))
            .and_then(|p| fs::read_dir(p).ok())
            .into_iter()
            .flat_map(|entries| entries.flatten().map(|e| e.path().join("cache2")))
            .collect();
        list.push(location("firefox_cache", "Cache de Firefox", "fermez Firefox avant", firefox, false));
    } else if cfg!(target_os = "macos") {
        let under = |tail: &str| home.as_ref().map(|p| p.join(tail)).into_iter().collect::<Vec<_>>();
        list.push(location("app_caches", "Caches des applications", "se reconstruisent tout seuls", under("Library/Caches"), false));
        list.push(location("logs", "Journaux des applications", "", under("Library/Logs"), true));
    } else {
        let under = |tail: &str| home.as_ref().map(|p| p.join(tail)).into_iter().collect::<Vec<_>>();
        list.push(location("tmp", "Fichiers temporaires (/tmp)", "", vec![PathBuf::from("/tmp")], true));
        list.push(location("thumbnails", "Cache des miniatures", "se reconstruit tout seul", under(".cache/thumbnails"), true));
        list.push(location("app_caches", "Caches des applications", "se reconstruisent tout seuls", under(".cache"), false));
    }
    list.retain(|l| !l.paths.is_empty());
    list
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::modules::disk_tools::walk::testing::{put, scratch};
    use filetime::{set_file_mtime, FileTime};

    fn age(path: &Path, hours: u64) {
        let time = SystemTime::now() - Duration::from_secs(hours * 3600);
        set_file_mtime(path, FileTime::from_system_time(time)).unwrap();
    }

    fn cleaner(base: &Path) -> TempCleaner {
        TempCleaner::with_locations(vec![
            location("temp", "Temp", "", vec![base.join("temp")], true),
            location("cache", "Cache", "note", vec![base.join("cache")], false),
        ])
    }

    #[test]
    fn only_old_regular_files_of_known_locations_are_cleaned() {
        let base = scratch("cleaner");
        put(&base.join("temp/vieux.tmp"), &[0; 1000]);
        put(&base.join("temp/sous/vieux2.tmp"), &[0; 500]);
        put(&base.join("temp/recent.tmp"), &[0; 77]);
        put(&base.join("cache/c.bin"), &[0; 2000]);
        put(&base.join("documents/precieux.docx"), &[0; 9]);
        for old in ["temp/vieux.tmp", "temp/sous/vieux2.tmp", "cache/c.bin", "documents/precieux.docx"] {
            age(&base.join(old), 100);
        }
        let tool = cleaner(&base);
        let scan = tool.run(&Input::new().with("hours", 24)).unwrap();
        let sel = scan.selection.unwrap();
        assert_eq!(sel.rows.len(), 2);
        assert_eq!((sel.rows[0].cells[1].as_str(), sel.rows[0].checked, sel.rows[1].checked), ("2", true, false));
        assert_eq!(scan.table[2].value, format_size(3500));

        // Un emplacement inconnu (chemin de l'interface) est refusé : rien n'est supprimé.
        let denied = tool.result_action("clean", &[base.join("documents").display().to_string()], &sel.context, &Input::new(), &|_| {}).unwrap();
        assert!(denied.grid.unwrap().rows[0][2].contains("refusé"));
        assert!(base.join("documents/precieux.docx").exists());

        let done = tool.result_action("clean", &["temp".into()], &sel.context, &Input::new(), &|_| {}).unwrap();
        assert_eq!(done.table[0].value, "2");
        assert!(!base.join("temp/vieux.tmp").exists());
        assert!(!base.join("temp/sous").exists(), "le sous-dossier devenu vide disparaît");
        assert!(base.join("temp").exists(), "l'emplacement lui-même reste");
        assert!(base.join("temp/recent.tmp").exists(), "fichier récent conservé");
        assert!(base.join("cache/c.bin").exists(), "emplacement non coché intact");
        assert!(base.join("documents/precieux.docx").exists());
        assert!(tool.result_action("clean", &[], &sel.context, &Input::new(), &|_| {}).is_err());
    }

    #[test]
    fn zero_hours_cleans_everything_and_empty_scan_says_so() {
        let base = scratch("cleaner0");
        put(&base.join("temp/a.tmp"), &[0; 10]);
        let tool = cleaner(&base);
        let sel = tool.run(&Input::new().with("hours", 0)).unwrap().selection.unwrap();
        assert_eq!(sel.rows.len(), 1);
        tool.result_action("clean", &["temp".into()], &sel.context, &Input::new(), &|_| {}).unwrap();
        let again = tool.result_action("rescan", &[], &sel.context, &Input::new(), &|_| {}).unwrap();
        assert!(again.selection.unwrap().rows.is_empty());
        assert!(again.text.contains("Rien à nettoyer"));
    }

    #[test]
    fn links_are_never_followed_or_deleted_through() {
        #[cfg(unix)]
        {
            let base = scratch("cleaner-link");
            put(&base.join("precieux/doc.txt"), &[0; 5]);
            age(&base.join("precieux/doc.txt"), 100);
            fs::create_dir_all(base.join("temp")).unwrap();
            std::os::unix::fs::symlink(base.join("precieux"), base.join("temp/lien")).unwrap();
            let tool = TempCleaner::with_locations(vec![location("temp", "Temp", "", vec![base.join("temp")], true)]);
            tool.result_action("clean", &["temp".into()], "0", &Input::new(), &|_| {}).unwrap();
            assert!(base.join("precieux/doc.txt").exists());
        }
    }

    #[test]
    fn the_real_locations_are_well_formed() {
        for l in system_locations() {
            assert!(!l.id.is_empty() && !l.paths.is_empty());
            assert!(l.paths.iter().all(|p| p.components().count() >= 2), "{l:?}");
        }
    }
}
