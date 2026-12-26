//! « Surveillance d'un dossier » : on enregistre l'état d'un dossier (taille, date et empreinte SHA-256 de chaque fichier) comme
//! référence, puis chaque comparaison dit ce qui a changé depuis : fichiers modifiés, supprimés, ajoutés, déplacés. La comparaison
//! ne modifie rien (l'outil est donc « surveillable » : le mécanisme d'alertes en arrière-plan la refait à intervalle régulier) ;
//! la référence ne se remplace que par un clic, après confirmation.

mod diff;
mod reference;
mod scan;
#[cfg(test)]
mod tests;

use std::path::{Path, PathBuf};

use diff::{Change, Diff, Status};
use multitool_core::i18n::tr;
use multitool_core::tf;
use multitool_core::{format_size, Field, Grid, Input, Output, ProgressUpdate, ResultAction, Selection, Utility, UtilityError, UtilityInfo};
use reference::Reference;
use scan::{FileState, Method, Options};
use serde::{Deserialize, Serialize};
use serde_json::json;

pub fn register(registry: &mut multitool_core::Registry) {
    registry.register(Box::new(FolderWatch));
}

pub struct FolderWatch;

/// Nombre maximal de lignes du tableau des changements.
const MAX_ROWS: usize = 5000;

fn methods() -> [(&'static str, &'static str); 2] {
    [
        ("content", tr("Contenu (empreinte SHA-256 : voit tout, plus lent)", "Content (SHA-256 fingerprint: sees everything, slower)")),
        ("quick", tr("Taille et date (très rapide, ne voit pas une date remise à l'identique)", "Size and date (very fast, misses a file whose date was put back)")),
    ]
}

impl Utility for FolderWatch {
    fn info(&self) -> UtilityInfo {
        UtilityInfo::new(
            "folder_watch",
            tr("Surveillance d'un dossier", "Folder monitoring"),
            tr(
                "Enregistre l'état d'un dossier (taille, date et empreinte de chaque fichier) comme référence, puis dit quels fichiers ont été modifiés, supprimés, ajoutés ou déplacés depuis. Peut être surveillé en arrière-plan.",
                "Records the state of a folder (size, date and fingerprint of each file) as a reference, then tells which files were modified, deleted, added or moved since. Can be watched in the background.",
            ),
            tr("Fichiers", "Files"),
        )
        .watchable()
        .order(80)
    }

    fn fields(&self) -> Vec<Field> {
        vec![
            Field::folder("folder", tr("Dossier à surveiller", "Folder to monitor")),
            Field::select("method", tr("Méthode de comparaison", "Comparison method"), &methods()).default_value(json!("content")),
            Field::checkbox("hidden", tr("Référence : inclure les fichiers et dossiers cachés (nom commençant par un point)", "Reference: include hidden files and folders (name starting with a dot)")).default_value(json!(true)),
            Field::text("exclude", tr("Référence : noms à ignorer (séparés par des virgules)", "Reference: names to ignore (separated by commas)")).placeholder(tr("ex. : .git, node_modules, *.tmp", "e.g. .git, node_modules, *.tmp")).optional().advanced(),
            Field::text("reference", tr("Fichier de référence", "Reference file")).placeholder(tr("par défaut : rangé dans les données de l'application", "default: kept in the application data")).optional().advanced(),
        ]
    }

    fn run(&self, input: &Input) -> Result<Output, UtilityError> {
        self.run_with_progress(input, &|_| {})
    }

    fn run_with_progress(&self, input: &Input, progress: &dyn Fn(ProgressUpdate)) -> Result<Output, UtilityError> {
        compare_view(&Params::from_input(input)?, &crate::util::data_dir(), progress)
    }

    fn result_action(&self, action: &str, _keys: &[String], context: &str, _input: &Input, progress: &dyn Fn(ProgressUpdate)) -> Result<Output, UtilityError> {
        match action {
            "save" => {
                let params: Params = serde_json::from_str(context).map_err(|_| UtilityError::Failed(tr("Le contexte est perdu : relancez la comparaison.", "The context is lost: run the comparison again.").into()))?;
                save_view(&params.validated()?, &crate::util::data_dir(), progress)
            }
            other => Err(UtilityError::NotFound(tf!("action « {other} »", "action “{other}”"))),
        }
    }
}

fn bad(message: impl Into<String>) -> UtilityError {
    UtilityError::InvalidInput(message.into())
}

/// Les réglages du formulaire ; sert aussi de contexte au bouton d'enregistrement.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Params {
    folder: String,
    method: String,
    hidden: bool,
    exclude: String,
    reference: String,
}

impl Params {
    fn from_input(input: &Input) -> Result<Self, UtilityError> {
        Self { folder: input.string("folder"), method: input.string("method"), hidden: input.bool("hidden"), exclude: input.string("exclude"), reference: input.string("reference") }.validated()
    }

    /// Vérifie les réglages et remplace le dossier par son chemin complet.
    fn validated(mut self) -> Result<Self, UtilityError> {
        let text = self.folder.trim().trim_matches('"').to_string();
        if text.is_empty() {
            return Err(bad(tr("Choisissez le dossier à surveiller.", "Choose the folder to monitor.")));
        }
        let canonical = std::fs::canonicalize(&text).map_err(|_| bad(tr("Dossier introuvable : vérifiez le chemin.", "Folder not found: check the path.")))?;
        let canonical = crate::util::without_verbatim_prefix(canonical);
        if !canonical.is_dir() {
            return Err(bad(tr("Ce chemin n'est pas un dossier.", "This path is not a folder.")));
        }
        if canonical.parent().is_none() {
            return Err(bad(tr("Choisissez un dossier précis, pas la racine d'un disque.", "Choose a specific folder, not the root of a disk.")));
        }
        if Method::from_id(&self.method).is_none() {
            return Err(bad(tf!("Méthode inconnue : {}", "Unknown method: {}", self.method)));
        }
        self.folder = canonical.display().to_string();
        Ok(self)
    }

    fn folder_path(&self) -> PathBuf {
        PathBuf::from(&self.folder)
    }

    fn method(&self) -> Method {
        Method::from_id(&self.method).unwrap_or(Method::Content)
    }

    fn options(&self) -> Options {
        Options { method: self.method(), hidden: self.hidden, exclude: scan::parse_exclude(&self.exclude) }
    }

    fn reference_path(&self, store: &Path) -> PathBuf {
        reference::location(&self.folder_path(), &self.reference, store)
    }
}

/// Le fichier de référence, s'il est dans le dossier surveillé, ne doit pas compter parmi les fichiers surveillés.
fn skipped_file(reference_path: &Path) -> Option<PathBuf> {
    let name = reference_path.file_name()?;
    let parent = reference_path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    Some(crate::util::without_verbatim_prefix(std::fs::canonicalize(parent).ok()?).join(name))
}

/// Date locale « AAAA-MM-JJ HH:MM » d'un nombre de secondes depuis 1970.
fn when(secs: i64) -> String {
    jiff::Timestamp::from_second(secs).map(|t| t.to_zoned(jiff::tz::TimeZone::system()).strftime("%Y-%m-%d %H:%M").to_string()).unwrap_or_else(|_| "?".into())
}

fn now() -> i64 {
    jiff::Timestamp::now().as_second()
}

fn state_text(state: &Option<FileState>) -> String {
    state.as_ref().map(|s| format!("{}, {}", format_size(s.size), when(s.mtime))).unwrap_or_default()
}

fn describe_reference(reference: &Reference) -> String {
    tf!("{} · {} fichier(s), {}", "{} · {} file(s), {}", when(reference.created), reference.files.len(), format_size(reference.total_size()))
}

fn describe_settings(reference: &Reference) -> String {
    let hidden = if reference.hidden { tr("fichiers cachés inclus", "hidden files included") } else { tr("fichiers cachés ignorés", "hidden files ignored") };
    if reference.exclude.is_empty() {
        hidden.to_string()
    } else {
        tf!("{hidden} ; ignorés : {}", "{hidden}; ignored: {}", reference.exclude.join(", "))
    }
}

fn remark(change: &Change, method: Method) -> String {
    match change.status {
        Status::Modified if method == Method::Content => tr("contenu différent", "different content").into(),
        Status::Modified => tr("taille ou date différente", "different size or date").into(),
        Status::Moved => tf!("déplacé ou renommé depuis « {} »", "moved or renamed from “{}”", change.from.clone().unwrap_or_default()),
        Status::Unreadable => tr("illisible : n'a pas pu être vérifié", "unreadable: could not be checked").into(),
        Status::Deleted | Status::Added => String::new(),
    }
}

fn verdict(diff: &Diff, reference: &Reference) -> String {
    if diff.changes.is_empty() {
        return tf!("Aucun changement depuis la référence du {}.", "No change since the reference of {}.", when(reference.created));
    }
    let mut parts = Vec::new();
    for (status, singular_fr, singular_en) in [(Status::Modified, "modifié(s)", "modified"), (Status::Deleted, "supprimé(s)", "deleted"), (Status::Added, "ajouté(s)", "added"), (Status::Moved, "déplacé(s)", "moved"), (Status::Unreadable, "illisible(s)", "unreadable")] {
        let count = diff.count(status);
        if count > 0 {
            parts.push(format!("{count} {}", tr(singular_fr, singular_en)));
        }
    }
    tf!("{} changement(s) depuis la référence du {} : {}.", "{} change(s) since the reference of {}: {}.", diff.changes.len(), when(reference.created), parts.join(", "))
}

/// Bouton et phrase d'état sous les résultats : la référence se remplace seulement par un clic.
fn reference_actions(params: &Params, existing: Option<&Reference>, state: &str, changes: Option<usize>) -> Selection {
    let mut selection = Selection::new(tr("Référence du dossier", "Folder reference"), &[tr("Référence", "Reference")]);
    selection.empty_message = state.to_string();
    selection.context = serde_json::to_string(params).unwrap_or_default();
    selection.actions = vec![match existing {
        None => ResultAction::new("save", tr("Enregistrer l'état actuel comme référence", "Record the current state as the reference")),
        Some(reference) => {
            let mut question = tf!("Remplacer la référence du {} par l'état actuel du dossier ?", "Replace the reference of {} with the current state of the folder?", when(reference.created));
            if let Some(changes) = changes.filter(|n| *n > 0) {
                question.push(' ');
                question.push_str(&tf!("Les {changes} changement(s) affichés deviendront la nouvelle normale.", "The {changes} change(s) shown will become the new normal."));
            }
            ResultAction::new("save", tr("Remplacer la référence par l'état actuel", "Replace the reference with the current state")).confirm(&question)
        }
    }];
    selection
}

fn compare_view(params: &Params, store: &Path, progress: &dyn Fn(ProgressUpdate)) -> Result<Output, UtilityError> {
    let folder = params.folder_path();
    let reference_path = params.reference_path(store);
    let skip = skipped_file(&reference_path);
    let mut rows = vec![(tr("Dossier", "Folder").to_string(), folder.display().to_string())];
    let reference = match reference::read(&reference_path) {
        Ok(found) => found,
        Err(message) => return Ok(damaged_view(params, &reference_path, &message, rows)),
    };
    let Some(reference) = reference else {
        return Ok(first_time_view(params, &reference_path, skip.as_deref(), rows, progress));
    };
    let options = Options { method: params.method(), hidden: reference.hidden, exclude: reference.exclude.clone() };
    let current = scan::scan(&folder, &options, skip.as_deref(), progress);
    if current.truncated {
        return Err(too_many());
    }
    let diff = match diff::compare(&reference, &current, params.method()) {
        Ok(diff) => diff,
        // Méthode incompatible avec la référence : on l'explique, et on laisse la possibilité d'en enregistrer une nouvelle.
        Err(message) => {
            rows.insert(0, (tr("Verdict", "Verdict").to_string(), message));
            rows.push((tr("Référence", "Reference").to_string(), describe_reference(&reference)));
            rows.push((tr("Fichier de référence", "Reference file").to_string(), reference_path.display().to_string()));
            let state = tf!("Référence du {}.", "Reference of {}.", describe_reference(&reference));
            return Ok(Output::table(rows).with_selection(reference_actions(params, Some(&reference), &state, None)));
        }
    };
    rows.insert(0, (tr("Verdict", "Verdict").to_string(), verdict(&diff, &reference)));
    rows.push((tr("Référence", "Reference").to_string(), describe_reference(&reference)));
    if Path::new(&reference.folder) != folder.as_path() {
        rows.push((tr("Dossier de la référence", "Folder of the reference").to_string(), tf!("{} (autre emplacement : la comparaison se fait sur les chemins relatifs)", "{} (another location: the comparison uses relative paths)", reference.folder)));
    }
    rows.push((tr("Réglages de la référence", "Reference settings").to_string(), format!("{} ; {}", reference.method.label(), describe_settings(&reference))));
    rows.push((tr("Méthode de comparaison", "Comparison method").to_string(), params.method().label().to_string()));
    rows.push((tr("Fichiers actuellement", "Files now").to_string(), format!("{} ({})", current.files.len(), format_size(current.total_size()))));
    rows.push((tr("Inchangés", "Unchanged").to_string(), unchanged_text(&diff)));
    if current.unreadable_dirs > 0 {
        rows.push((tr("Dossiers illisibles", "Unreadable folders").to_string(), current.unreadable_dirs.to_string()));
    }
    rows.push((tr("Fichier de référence", "Reference file").to_string(), reference_path.display().to_string()));
    let mut grid = Grid::new(&[tr("Statut", "Status"), tr("Fichier", "File"), tr("Avant", "Before"), tr("Après", "After"), tr("Remarque", "Remark")]);
    for change in diff.changes.iter().take(MAX_ROWS) {
        grid.push(vec![change.status.label().to_string(), change.path.clone(), state_text(&change.before), state_text(&change.after), remark(change, params.method())]);
    }
    let mut text = String::new();
    if diff.changes.len() > MAX_ROWS {
        text.push_str(&tf!("Les {MAX_ROWS} premiers changements sur {} sont listés.\n", "The first {MAX_ROWS} changes out of {} are listed.\n", diff.changes.len()));
    }
    text.push_str(tr(
        "Cette comparaison ne modifie rien. Quand les changements sont normaux, « Remplacer la référence par l'état actuel » en fait la nouvelle référence ; « Surveiller… » refait la comparaison à intervalle régulier et vous prévient.",
        "This comparison changes nothing. When the changes are expected, “Replace the reference with the current state” makes them the new reference; “Watch…” repeats the comparison at regular intervals and warns you.",
    ));
    let state = tf!("Référence du {}.", "Reference of {}.", describe_reference(&reference));
    let mut output = Output::table(rows).with_text(text).with_selection(reference_actions(params, Some(&reference), &state, Some(diff.changes.len())));
    if !diff.changes.is_empty() {
        output = output.with_grid(grid);
    }
    Ok(output)
}

fn unchanged_text(diff: &Diff) -> String {
    if diff.date_only > 0 {
        tf!("{} (dont {} avec une autre date mais le même contenu)", "{} ({} of them with another date but the same content)", diff.unchanged, diff.date_only)
    } else {
        diff.unchanged.to_string()
    }
}

fn too_many() -> UtilityError {
    UtilityError::Failed(tf!(
        "Trop de fichiers (plus de {}) ou parcours trop long : choisissez un dossier plus petit ou ignorez des dossiers volumineux (par exemple « node_modules »).",
        "Too many files (over {}) or scan too long: choose a smaller folder or ignore large folders (for example “node_modules”).",
        scan::MAX_FILES
    ))
}

/// Pas encore de référence : on compte les fichiers (sans empreintes) et on propose d'en enregistrer une.
fn first_time_view(params: &Params, reference_path: &Path, skip: Option<&Path>, mut rows: Vec<(String, String)>, progress: &dyn Fn(ProgressUpdate)) -> Output {
    let options = Options { method: Method::Quick, ..params.options() };
    let current = scan::scan(&params.folder_path(), &options, skip, progress);
    let count = if current.truncated { tf!("plus de {}", "over {}", scan::MAX_FILES) } else { format!("{} ({})", current.files.len(), format_size(current.total_size())) };
    rows.insert(0, (tr("Verdict", "Verdict").to_string(), tr("Pas encore de référence pour ce dossier : enregistrez-en une pour pouvoir comparer.", "No reference for this folder yet: record one to be able to compare.").to_string()));
    rows.push((tr("Fichiers actuellement", "Files now").to_string(), count));
    rows.push((tr("La référence sera écrite dans", "The reference will be written to").to_string(), reference_path.display().to_string()));
    let state = tr("Aucune référence n'existe encore pour ce dossier.", "No reference exists for this folder yet.");
    let text = tr(
        "L'enregistrement relit chaque fichier pour calculer son empreinte : cela peut prendre du temps sur un gros dossier. Ensuite, chaque comparaison dit ce qui a changé.",
        "Recording reads every file to compute its fingerprint: this can take a while on a big folder. After that, each comparison tells what has changed.",
    );
    Output::table(rows).with_text(text).with_selection(reference_actions(params, None, state, None))
}

/// La référence existe mais ne se lit pas : on le dit, et on propose d'en enregistrer une nouvelle (le fichier d'un autre
/// genre ne sera de toute façon pas écrasé).
fn damaged_view(params: &Params, reference_path: &Path, message: &str, mut rows: Vec<(String, String)>) -> Output {
    rows.insert(0, (tr("Verdict", "Verdict").to_string(), message.to_string()));
    rows.push((tr("Fichier de référence", "Reference file").to_string(), reference_path.display().to_string()));
    let mut selection = reference_actions(params, None, tr("La référence ne peut pas être lue.", "The reference cannot be read."), None);
    selection.actions = vec![ResultAction::new("save", tr("Enregistrer une nouvelle référence", "Record a new reference")).confirm(tr(
        "Enregistrer une nouvelle référence à la place de ce fichier ? Un fichier qui n'est pas une référence de Multitool ne sera pas écrasé.",
        "Record a new reference in place of this file? A file that is not a Multitool reference will not be overwritten.",
    ))];
    Output::table(rows).with_selection(selection)
}

fn save_view(params: &Params, store: &Path, progress: &dyn Fn(ProgressUpdate)) -> Result<Output, UtilityError> {
    let folder = params.folder_path();
    let reference_path = params.reference_path(store);
    let skip = skipped_file(&reference_path);
    let previous = reference::read(&reference_path).ok().flatten();
    let options = params.options();
    let current = scan::scan(&folder, &options, skip.as_deref(), progress);
    if current.truncated {
        return Err(too_many());
    }
    let (files, size, unreadable) = (current.files.len(), current.total_size(), current.unreadable.len());
    let saved = Reference::from_scan(&folder, now(), options.method, options.hidden, options.exclude.clone(), current);
    reference::write(&reference_path, &saved).map_err(UtilityError::Failed)?;
    let mut rows = vec![
        (tr("Référence enregistrée", "Reference recorded").to_string(), when(saved.created)),
        (tr("Dossier", "Folder").to_string(), folder.display().to_string()),
        (tr("Fichiers", "Files").to_string(), format!("{files} ({})", format_size(size))),
        (tr("Réglages", "Settings").to_string(), format!("{} ; {}", saved.method.label(), describe_settings(&saved))),
        (tr("Fichier de référence", "Reference file").to_string(), reference_path.display().to_string()),
    ];
    if let Some(previous) = previous {
        rows.push((tr("Remplace la référence du", "Replaces the reference of").to_string(), when(previous.created)));
    }
    if unreadable > 0 {
        rows.push((tr("Fichiers illisibles, non suivis", "Unreadable files, not tracked").to_string(), unreadable.to_string()));
    }
    let text = tr(
        "À partir de maintenant, chaque comparaison part de cet état. Pour être prévenu des changements sans y penser, utilisez le bouton « Surveiller… » de l'outil.",
        "From now on, each comparison starts from this state. To be warned of changes without thinking about it, use the tool's “Watch…” button.",
    );
    Ok(Output::table(rows).with_text(text))
}
