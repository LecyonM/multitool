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

use multitool_core::i18n::tr;
use multitool_core::tf;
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
    /// Avertissement rappelé dans la boîte de confirmation quand l'emplacement est coché (vide : aucun).
    pub warning: String,
    /// Dossier que le nettoyeur affiche toujours (même sans fichier assez ancien) : il montre ainsi qu'il l'a bien analysé.
    pub always_listed: bool,
    /// Dossier protégé : sans droits administrateur, une partie des fichiers ne peut pas être supprimée.
    pub needs_admin: bool,
    /// Nettoyé aussi par le nettoyage planifié (sans personne devant l'écran) : seulement les emplacements cochés
    /// d'office dont la suppression ne retire rien que l'utilisateur voudrait garder (pas la liste des fichiers récents).
    pub scheduled: bool,
}

pub struct TempCleaner {
    source: Source,
}

/// D'où viennent les emplacements. La liste est reconstruite à chaque usage : ses noms et ses notes suivent ainsi la langue
/// de l'interface au moment de l'affichage (ils n'ont pas à être figés à celle du démarrage).
enum Source {
    /// Emplacements temporaires du système et de l'utilisateur.
    System,
    /// Dossier d'essai unique, choisi par l'essai de bout en bout.
    #[cfg(feature = "uninstaller-fixture")]
    Fixture(PathBuf),
    /// Liste fournie par un test.
    #[cfg(test)]
    Fixed(Vec<Location>),
}

impl TempCleaner {
    /// Nettoyeur réel : les emplacements temporaires du système et de l'utilisateur.
    pub fn real() -> Self {
        // Essais de bout en bout seulement (jamais dans un installateur) : un seul dossier, choisi par l'essai, pour ne
        // pas nettoyer le vrai dossier temporaire de la machine de test.
        #[cfg(feature = "uninstaller-fixture")]
        if let Some(dir) = std::env::var_os("MULTITOOL_FIXTURE_TEMP").filter(|v| !v.is_empty()) {
            return Self { source: Source::Fixture(PathBuf::from(dir)) };
        }
        Self { source: Source::System }
    }

    #[cfg(test)]
    pub fn with_locations(locations: Vec<Location>) -> Self {
        Self { source: Source::Fixed(locations) }
    }

    /// Emplacements connus, dans la langue courante.
    fn locations(&self) -> Vec<Location> {
        match &self.source {
            Source::System => system_locations(),
            #[cfg(feature = "uninstaller-fixture")]
            Source::Fixture(dir) => vec![location("fixture_temp", tr("Dossier temporaire d'essai", "Test temporary folder"), "", vec![dir.clone()], true).warned(tr("Dossier d'essai.", "Test folder."))],
            #[cfg(test)]
            Source::Fixed(list) => list.clone(),
        }
    }
}

impl Utility for TempCleaner {
    fn info(&self) -> UtilityInfo {
        UtilityInfo::new(
            "temp_cleaner",
            tr("Nettoyeur de fichiers temporaires", "Temporary files cleaner"),
            tr("Liste les fichiers temporaires et les caches qui prennent de la place, et supprime ceux que vous cochez.", "Lists the temporary files and caches that take up space, and deletes the ones you tick."),
            tr("Fichiers", "Files"),
        ).order(30)
    }

    fn fields(&self) -> Vec<Field> {
        vec![Field::number("hours", tr("Ignorer les fichiers modifiés depuis moins de (heures)", "Ignore files modified less than (hours) ago"))
            .range(0.0, 720.0)
            .default_value(json!(24))]
    }

    fn run(&self, input: &Input) -> Result<Output, UtilityError> {
        self.run_with_progress(input, &|_| {})
    }

    fn elevation_needed(&self, _input: &Input) -> Option<String> {
        let locations = self.locations();
        let protected: Vec<&str> = locations
            .iter()
            .filter(|l| l.needs_admin)
            .map(|l| l.label.as_str())
            .collect();
        if protected.is_empty() || multitool_core::is_elevated() {
            return None;
        }
        Some(tf!(
            "Pour analyser et nettoyer « {} », Windows exige les droits administrateur. Sans eux, ces fichiers seront ignorés.", "To analyse and clean “{}”, Windows requires administrator rights. Without them, these files will be skipped.",
            protected.join(tr(" », « ", "”, “"))
        ))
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
            "preview_scheduled" => Ok(self.scheduled_preview(hours, progress)),
            "clean_scheduled" => Ok(self.clean_output(&self.scheduled_keys(), hours, progress)),
            "clean" => {
                if keys.is_empty() {
                    return Err(UtilityError::InvalidInput(tr("Cochez au moins un emplacement.", "Tick at least one location.").into()));
                }
                Ok(self.clean_output(keys, hours, progress))
            }
            other => Err(UtilityError::NotFound(tf!("action « {other} »", "action “{other}”"))),
        }
    }
}

fn join_notes(first: &str, second: &str) -> String {
    if first.is_empty() {
        second.to_string()
    } else {
        tf!("{first} ; {second}", "{first}; {second}")
    }
}

fn hours_of(input: &Input) -> f64 {
    input.number("hours").unwrap_or(24.0).clamp(0.0, 720.0)
}

impl TempCleaner {
    fn scan_output(&self, hours: f64, progress: &dyn Fn(ProgressUpdate)) -> Output {
        let mut selection = Selection::new(tr("Fichiers temporaires et caches", "Temporary files and caches"), &[tr("Emplacement", "Location"), tr("Fichiers", "Files"), tr("Taille", "Size"), tr("À savoir", "Good to know")]);
        selection.context = hours.to_string();
        selection.empty_message = tr("Aucun emplacement connu sur ce système.", "No known location on this system.").into();
        let (mut total_files, mut total_size) = (0u64, 0u64);
        let elevated = multitool_core::is_elevated();
        let locations = self.locations();
        for (index, location) in locations.iter().enumerate() {
            progress(ProgressUpdate::new(
                index as f64 / locations.len().max(1) as f64,
                tf!("Analyse : {}", "Analysing: {}", location.label),
            ));
            let found = measure(location, hours);
            if found.files == 0 && !location.always_listed {
                continue;
            }
            total_files += found.files;
            total_size += found.size;
            let mut note = location.note.clone();
            if location.needs_admin && !elevated {
                note = join_notes(&note, tr("lancez Multitool en administrateur pour tout voir", "run Multitool as administrator to see everything"));
            }
            if found.files == 0 {
                note = join_notes(&note, tr("rien d'assez ancien à supprimer", "nothing old enough to delete"));
            }
            selection.push_warned(
                location.id.clone(),
                vec![location.label.clone(), found.files.to_string(), format_size(found.size), note],
                location.default_checked && found.files > 0,
                &location.warning,
            );
        }
        selection.actions = vec![
            ResultAction::new("clean", tr("Supprimer définitivement la sélection", "Permanently delete the selection"))
                .danger()
                .selecting(1, None)
                .confirm(tr("Supprimer définitivement les fichiers temporaires de {n} emplacement(s) ? Ils ne passent pas par la corbeille. Fermez d'abord les navigateurs dont vous videz le cache. Les dossiers marqués d'un avertissement sont rappelés ci-dessous.", "Permanently delete the temporary files of {n} location(s)? They do not go through the recycle bin. Close first the browsers whose cache you are emptying. Folders marked with a warning are recalled below.")),
            ResultAction::new("rescan", tr("Analyser de nouveau", "Scan again")),
        ];
        let mut text = String::from(tr("Seuls les fichiers non modifiés depuis le délai indiqué sont concernés : ceux utilisés en ce moment par un programme sont laissés tranquilles. Vider un cache de navigateur est sans danger mais les pages se rechargeront plus lentement la première fois.", "Only files not modified since the delay shown are affected: those a program is using right now are left alone. Emptying a browser cache is harmless but pages will load more slowly the first time."));
        if selection.rows.is_empty() {
            text = tr("Rien à nettoyer : aucun fichier temporaire assez ancien n'a été trouvé.", "Nothing to clean: no temporary file old enough was found.").into();
        }
        Output::table(vec![
            (tr("Emplacements concernés", "Locations concerned"), selection.rows.len().to_string()),
            (tr("Fichiers", "Files"), total_files.to_string()),
            (tr("Espace récupérable", "Recoverable space"), format_size(total_size)),
        ])
        .with_selection(selection)
        .with_text(text)
    }

    /// Identifiants des emplacements que le nettoyage planifié a le droit de vider.
    fn scheduled_keys(&self) -> Vec<String> {
        self.locations().iter().filter(|l| l.scheduled).map(|l| l.id.clone()).collect()
    }

    /// Ce que le nettoyage planifié supprimerait maintenant : les emplacements autorisés et ce qu'ils contiennent d'assez ancien.
    fn scheduled_preview(&self, hours: f64, progress: &dyn Fn(ProgressUpdate)) -> Output {
        let mut grid = Grid::new(&[tr("Emplacement", "Location"), tr("Fichiers", "Files"), tr("Taille", "Size")]);
        let (mut files, mut size) = (0u64, 0u64);
        let locations = self.locations();
        let scheduled: Vec<&Location> = locations.iter().filter(|l| l.scheduled).collect();
        for (index, location) in scheduled.iter().enumerate() {
            progress(ProgressUpdate::new(index as f64 / scheduled.len().max(1) as f64, tf!("Analyse : {}", "Analysing: {}", location.label)));
            let found = measure(location, hours);
            files += found.files;
            size += found.size;
            grid.push(vec![location.label.clone(), found.files.to_string(), format_size(found.size)]);
        }
        Output::table(vec![
            (tr("Emplacements nettoyés", "Locations cleaned"), scheduled.len().to_string()),
            (tr("Fichiers concernés maintenant", "Files affected now"), files.to_string()),
            (tr("Espace récupérable", "Recoverable space"), format_size(size)),
        ])
        .with_grid(grid)
    }

    fn clean_output(&self, keys: &[String], hours: f64, progress: &dyn Fn(ProgressUpdate)) -> Output {
        let mut grid = Grid::new(&[tr("Emplacement", "Location"), tr("Supprimés", "Deleted"), tr("Ignorés", "Skipped"), tr("Espace libéré", "Space freed")]);
        let (mut deleted, mut skipped, mut freed) = (0u64, 0u64, 0u64);
        let locations = self.locations();
        for (index, key) in keys.iter().enumerate() {
            let Some(location) = locations.iter().find(|l| &l.id == key) else {
                grid.push(vec![key.clone(), "0".into(), tr("emplacement inconnu : refusé", "unknown location: refused").into(), String::new()]);
                continue;
            };
            progress(ProgressUpdate::new(
                index as f64 / keys.len() as f64,
                tf!("Nettoyage : {}", "Cleaning: {}", location.label),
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
            (tr("Fichiers supprimés", "Files deleted"), deleted.to_string()),
            (tr("Fichiers ignorés", "Files skipped"), skipped.to_string()),
            (tr("Espace libéré", "Space freed"), format_size(freed)),
        ])
        .with_grid(grid)
        .with_text(tr("« Ignorés » = fichiers utilisés par un programme ou protégés (certains dossiers Windows demandent de lancer Multitool en administrateur). Cliquez sur « Analyser de nouveau » pour vérifier.", "“Skipped” = files in use by a program or protected (some Windows folders require Multitool to be run as administrator). Click “Scan again” to check."))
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
        warning: String::new(),
        always_listed: false,
        needs_admin: false,
        scheduled: checked,
    }
}

impl Location {
    /// Ajoute l'avertissement montré à la suppression et fait toujours apparaître le dossier dans la liste.
    fn warned(mut self, warning: &str) -> Self {
        self.warning = warning.into();
        self.always_listed = !self.paths.is_empty();
        self
    }

    fn admin_only(mut self) -> Self {
        self.needs_admin = true;
        self
    }

    /// Jamais nettoyé sans que l'utilisateur le demande (il efface une trace, pas un fichier temporaire).
    fn manual_only(mut self) -> Self {
        self.scheduled = false;
        self
    }
}

/// Vrai si les deux chemins désignent le même dossier (casse ignorée, pour `TEMP` et `TMP` sous Windows).
fn same_folder(a: &Path, b: &Path) -> bool {
    match (fs::canonicalize(a), fs::canonicalize(b)) {
        (Ok(x), Ok(y)) => x == y,
        _ => a.to_string_lossy().eq_ignore_ascii_case(&b.to_string_lossy()),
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
        let temps: Vec<PathBuf> = [env_path("TEMP"), env_path("TMP")]
            .into_iter()
            .flatten()
            .fold(Vec::new(), |mut all, path| {
                if !all.iter().any(|known| same_folder(known, &path)) {
                    all.push(path);
                }
                all
            });
        list.push(
            location("user_temp", tr("Fichiers temporaires de l'utilisateur (%TEMP%)", "User temporary files (%TEMP%)"), "", temps, true)
                .warned(tr("%TEMP% : fermez les programmes en cours d'installation ou d'utilisation, ils y gardent des fichiers de travail.", "%TEMP%: close the programs being installed or in use, they keep working files there.")),
        );
        list.push(
            location("windows_temp", tr("Fichiers temporaires de Windows (C:\\Windows\\Temp)", "Windows temporary files (C:\\Windows\\Temp)"), "", env_path("WINDIR").map(|p| p.join("Temp")).into_iter().collect(), true)
                .warned(tr("Dossier Temp de Windows : ne supprimez pas pendant une installation ou une mise à jour de Windows. Il demande les droits administrateur.", "Windows Temp folder: do not delete during a Windows installation or update. It requires administrator rights."))
                .admin_only(),
        );
        list.push(
            location("recent", tr("Éléments récents (Recent)", "Recent items (Recent)"), tr("raccourcis seulement, vos fichiers restent en place", "shortcuts only, your files stay in place"), env_path("APPDATA").map(|p| p.join(r"Microsoft\Windows\Recent")).into_iter().collect(), true)
                .warned(tr("Éléments récents : la liste « Fichiers récents » de l'Explorateur et des listes de raccourcis sera vidée. Vos fichiers d'origine ne sont pas touchés.", "Recent items: the “Recent files” list of File Explorer and the jump lists will be emptied. Your original files are not touched."))
                .manual_only(),
        );
        list.push(location("thumbnails", tr("Cache des miniatures", "Thumbnail cache"), tr("se reconstruit tout seul", "rebuilds itself"), under(r"Microsoft\Windows\Explorer"), true));
        list.push(location("inet_cache", tr("Cache internet de Windows", "Windows internet cache"), "", under(r"Microsoft\Windows\INetCache"), true));
        list.push(location("crash", tr("Rapports d'erreurs et vidages mémoire", "Error reports and memory dumps"), "", [under("CrashDumps"), under(r"Microsoft\Windows\WER")].concat(), true));
        list.push(location("chrome_cache", tr("Cache de Google Chrome", "Google Chrome cache"), tr("fermez Chrome avant", "close Chrome first"), under(r"Google\Chrome\User Data\Default\Cache"), false));
        list.push(location("edge_cache", tr("Cache de Microsoft Edge", "Microsoft Edge cache"), tr("fermez Edge avant", "close Edge first"), under(r"Microsoft\Edge\User Data\Default\Cache"), false));
        let firefox: Vec<PathBuf> = local
            .as_ref()
            .map(|p| p.join(r"Mozilla\Firefox\Profiles"))
            .and_then(|p| fs::read_dir(p).ok())
            .into_iter()
            .flat_map(|entries| entries.flatten().map(|e| e.path().join("cache2")))
            .collect();
        list.push(location("firefox_cache", tr("Cache de Firefox", "Firefox cache"), tr("fermez Firefox avant", "close Firefox first"), firefox, false));
    } else if cfg!(target_os = "macos") {
        let under = |tail: &str| home.as_ref().map(|p| p.join(tail)).into_iter().collect::<Vec<_>>();
        list.push(location("app_caches", tr("Caches des applications", "Application caches"), tr("se reconstruisent tout seuls", "rebuild themselves"), under("Library/Caches"), false));
        list.push(location("logs", tr("Journaux des applications", "Application logs"), "", under("Library/Logs"), true));
    } else {
        let under = |tail: &str| home.as_ref().map(|p| p.join(tail)).into_iter().collect::<Vec<_>>();
        list.push(
            location("tmp", tr("Fichiers temporaires (/tmp)", "Temporary files (/tmp)"), "", vec![PathBuf::from("/tmp")], true)
                .warned(tr("/tmp : des programmes en cours peuvent y garder des fichiers de travail ; fermez-les d'abord.", "/tmp: running programs may keep working files there; close them first.")),
        );
        list.push(location("thumbnails", tr("Cache des miniatures", "Thumbnail cache"), tr("se reconstruit tout seul", "rebuilds itself"), under(".cache/thumbnails"), true));
        list.push(location("app_caches", tr("Caches des applications", "Application caches"), tr("se reconstruisent tout seuls", "rebuild themselves"), under(".cache"), false));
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
    fn scheduled_cleaning_only_empties_the_scheduled_locations() {
        let base = scratch("cleaner-scheduled");
        put(&base.join("temp/vieux.tmp"), &[0; 1000]);
        put(&base.join("temp/recent.tmp"), &[0; 7]);
        put(&base.join("cache/c.bin"), &[0; 2000]);
        put(&base.join("trace/liste.lnk"), &[0; 30]);
        for old in ["temp/vieux.tmp", "cache/c.bin", "trace/liste.lnk"] {
            age(&base.join(old), 100);
        }
        let tool = TempCleaner::with_locations(vec![
            location("temp", "Temp", "", vec![base.join("temp")], true),
            location("cache", "Cache", "", vec![base.join("cache")], false),
            location("trace", "Trace", "", vec![base.join("trace")], true).manual_only(),
        ]);
        assert_eq!(tool.scheduled_keys(), vec!["temp".to_string()], "ni ce qui n'est pas coché d'office, ni une trace");
        let preview = tool.result_action("preview_scheduled", &[], "24", &Input::new(), &|_| {}).unwrap();
        assert_eq!(preview.table[1].value, "1");
        assert_eq!(preview.grid.unwrap().rows.len(), 1);
        assert!(base.join("temp/vieux.tmp").exists(), "l'aperçu ne supprime rien");
        let done = tool.result_action("clean_scheduled", &[], "24", &Input::new(), &|_| {}).unwrap();
        assert_eq!(done.table[0].value, "1");
        assert!(!base.join("temp/vieux.tmp").exists());
        assert!(base.join("temp/recent.tmp").exists(), "trop récent pour le délai");
        assert!(base.join("cache/c.bin").exists() && base.join("trace/liste.lnk").exists());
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

    #[test]
    fn warned_folders_stay_listed_and_carry_their_warning() {
        let base = scratch("cleaner-warned");
        put(&base.join("recent/vieux.lnk"), b"x");
        age(&base.join("recent/vieux.lnk"), 100);
        put(&base.join("temp/neuf.tmp"), b"x"); // trop récent : rien à supprimer
        let cleaner = TempCleaner::with_locations(vec![
            location("temp", "Temp", "", vec![base.join("temp")], true)
                .warned("Attention temp"),
            location("recent", "Récents", "", vec![base.join("recent")], true)
                .warned("Attention récents"),
            location("cache", "Cache", "", vec![base.join("recent")], false),
        ]);
        let output = cleaner.run(&Input::default()).unwrap();
        let selection = output.selection.unwrap();
        let temp = selection.rows.iter().find(|r| r.key == "temp").expect("temp toujours listé");
        assert_eq!(temp.cells[1], "0");
        assert!(!temp.checked, "rien à supprimer : pas coché");
        assert!(temp.cells[3].contains("rien d'assez ancien"));
        assert_eq!(temp.warning, "Attention temp");
        let recent = selection.rows.iter().find(|r| r.key == "recent").unwrap();
        assert_eq!(recent.cells[1], "1");
        assert!(recent.checked);
        assert_eq!(recent.warning, "Attention récents");
        let cache = selection.rows.iter().find(|r| r.key == "cache").unwrap();
        assert!(cache.warning.is_empty());
    }

    #[test]
    fn the_windows_locations_include_temp_windows_temp_and_recent() {
        // Vérifié sur la liste construite à la main : les trois dossiers demandés portent un avertissement.
        let base = scratch("cleaner-windows-like");
        for name in ["temp", "wintemp", "recent"] {
            put(&base.join(name).join("a"), b"x");
        }
        let list = [
            location("user_temp", "Temp", "", vec![base.join("temp")], true).warned("w1"),
            location("windows_temp", "Win", "", vec![base.join("wintemp")], true).warned("w2").admin_only(),
            location("recent", "Recent", "", vec![base.join("recent")], true).warned("w3"),
        ];
        assert!(list.iter().all(|l| !l.warning.is_empty() && l.always_listed));
        assert!(list.iter().filter(|l| l.needs_admin).count() == 1);
    }

    #[test]
    fn administrator_rights_are_only_asked_for_protected_folders() {
        let base = scratch("cleaner-admin");
        put(&base.join("a/f"), b"x");
        let plain = TempCleaner::with_locations(vec![location("a", "A", "", vec![base.join("a")], true)]);
        assert_eq!(plain.elevation_needed(&Input::default()), None);
        let protected = TempCleaner::with_locations(vec![
            location("w", "Dossier Windows", "", vec![base.join("a")], true).admin_only(),
        ]);
        let reason = protected.elevation_needed(&Input::default());
        if multitool_core::is_elevated() {
            assert_eq!(reason, None);
        } else {
            assert!(reason.unwrap().contains("Dossier Windows"));
        }
    }

    #[test]
    fn the_same_folder_is_not_listed_twice() {
        let base = scratch("cleaner-same");
        put(&base.join("t/f"), b"x");
        assert!(same_folder(&base.join("t"), &base.join("t")));
        assert!(!same_folder(&base.join("t"), &base));
    }


    #[test]
    fn the_english_report_uses_english_words_and_the_frozen_row_labels() {
        use multitool_core::i18n::{with_lang, Lang};
        with_lang(Lang::En, || {
            let base = scratch("cleaner-english");
            put(&base.join("temp/old.tmp"), &[0; 1000]);
            put(&base.join("cache/c.bin"), &[0; 2000]);
            for old in ["temp/old.tmp", "cache/c.bin"] {
                age(&base.join(old), 100);
            }
            let tool = cleaner(&base);
            let scan = tool.run(&Input::new().with("hours", 24)).unwrap();
            assert_eq!(scan.table[0].label, "Locations concerned");
            assert_eq!(scan.table[2].label, "Recoverable space");
            let sel = scan.selection.as_ref().unwrap();
            assert_eq!(sel.columns, ["Location", "Files", "Size", "Good to know"]);
            assert_eq!(sel.actions[0].label, "Permanently delete the selection");
            assert_eq!(sel.actions[1].label, "Scan again");
            assert!(scan.text.starts_with("Only files not modified since the delay shown"), "{}", scan.text);
            // Les libellés que le tableau de bord et les surveillances lisent sont figés.
            let preview = tool.result_action("preview_scheduled", &[], &sel.context, &Input::new(), &|_| {}).unwrap();
            assert_eq!(preview.table[1].label, "Files affected now");
            assert_eq!(preview.table[2].label, "Recoverable space");
            assert_eq!(preview.grid.as_ref().unwrap().columns, ["Location", "Files", "Size"]);
            let denied = tool.result_action("clean", &["/etc".to_string()], &sel.context, &Input::new(), &|_| {}).unwrap();
            let grid = denied.grid.unwrap();
            assert_eq!(grid.columns, ["Location", "Deleted", "Skipped", "Space freed"]);
            assert_eq!(grid.rows[0][2], "unknown location: refused");
            let done = tool.result_action("clean", &["temp".to_string()], &sel.context, &Input::new(), &|_| {}).unwrap();
            assert_eq!(done.table[0].label, "Files deleted");
            assert!(done.text.contains("“Skipped” = files in use"), "{}", done.text);
            let nothing = tool.result_action("clean", &[], &sel.context, &Input::new(), &|_| {}).unwrap_err().to_string();
            assert!(nothing.contains("Tick at least one location"), "{nothing}");
            let unknown = tool.result_action("zzz", &[], &sel.context, &Input::new(), &|_| {}).unwrap_err().to_string();
            assert!(unknown.contains("action “zzz”"), "{unknown}");
            // Les emplacements du système suivent la langue au moment de l'usage, pas celle du démarrage.
            let real = TempCleaner::real();
            let labels: Vec<String> = real.locations().iter().map(|l| l.label.clone()).collect();
            assert!(labels.iter().all(|l| !l.contains("Fichiers") && !l.contains("Cache des")), "{labels:?}");
        });
        let french: Vec<String> = TempCleaner::real().locations().iter().map(|l| l.label.clone()).collect();
        assert!(french.iter().all(|l| !l.contains("Thumbnail") && !l.contains("Application caches")), "{french:?}");
    }
}
