//! Mode « dossier entier » du Vérificateur de fichiers : chaque fichier est analysé comme en mode fichier
//! (les 16 premiers Mo sont lus, les empreintes couvrent tout le fichier jusqu'à 512 Mo), puis les résultats sont
//! classés du plus inquiétant au plus rassurant. Les liens symboliques et les jonctions ne sont jamais suivis.
//! La signature numérique et la marque « téléchargé depuis Internet » ne sont lues qu'en mode fichier (trop lent
//! pour des centaines de fichiers).

use std::path::{Path, PathBuf};
use std::time::Duration;

use multitool_core::i18n::tr;
use multitool_core::tf;
use multitool_core::{format_size, Grid, Output, ProgressUpdate, UtilityError};

use super::super::disk_tools::walk::{is_link, walk_files, Limits};
use super::model::Level;
use super::{analyze, classify, hashes_cover_sentence, inspect, partial_title, Analysis, Custom, Hashes, Verdict};

/// Nombre de fichiers analysés par défaut et maximal.
pub const DEFAULT_FILES: usize = 500;
pub const MAX_FILES: usize = 5000;
/// Octets lus pour l'analyse de chaque fichier.
const HEAD_LIMIT: u64 = 16 * 1024 * 1024;
/// Au-delà, les empreintes ne sont pas calculées (le fichier n'est lu qu'en partie).
const HASH_LIMIT: u64 = 512 * 1024 * 1024;

pub struct Options {
    pub recursive: bool,
    pub max_files: usize,
}

pub struct Entry {
    /// Chemin relatif au dossier choisi, avec des « / ».
    pub path: String,
    pub size: u64,
    pub analysis: Analysis,
    pub hashes: Option<Hashes>,
    pub score: u32,
    pub verdict: Verdict,
}

pub struct Scanned {
    pub entries: Vec<Entry>,
    /// Fichiers illisibles : (chemin, raison).
    pub unreadable: Vec<(String, String)>,
    /// Fichiers trouvés dans le dossier, y compris ceux qui dépassent le plafond.
    pub found: usize,
    /// Le parcours s'est arrêté avant la fin (trop d'éléments ou trop long).
    pub walk_stopped: bool,
}

/// Liste les fichiers ordinaires du dossier, triés par chemin ; liens et jonctions ignorés.
fn list_files(root: &Path, recursive: bool) -> (Vec<(PathBuf, u64)>, bool) {
    let mut files: Vec<(PathBuf, u64)> = Vec::new();
    let mut stopped = false;
    if recursive {
        let limits = Limits { max_entries: 300_000, max_time: Duration::from_secs(60) };
        stopped = walk_files(root, &limits, |path, size, _| files.push((path.to_path_buf(), size)), |_| {}).truncated;
    } else if let Ok(entries) = std::fs::read_dir(root) {
        for entry in entries.flatten() {
            let path = entry.path();
            if let Ok(meta) = std::fs::symlink_metadata(&path) {
                if !is_link(&meta) && meta.is_file() {
                    files.push((path, meta.len()));
                }
            }
        }
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));
    (files, stopped)
}

fn relative(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join("/")
}

/// Analyse un fichier du dossier.
fn scan_one(root: &Path, path: &Path, size: u64, custom: &Custom) -> Result<Entry, UtilityError> {
    let name = path.file_name().map_or_else(String::new, |n| n.to_string_lossy().into_owned());
    let inspected = inspect(path, size, HEAD_LIMIT, HASH_LIMIT, &|_| {})?;
    let mut analysis = analyze(&name, &inspected.head, size);
    if inspected.hashes.is_none() {
        for finding in analysis.findings.iter_mut().filter(|f| f.title == partial_title()) {
            finding.detail = finding.detail.replace(hashes_cover_sentence(), tr("Les empreintes n'ont pas été calculées : le fichier dépasse 512 Mo.", "The fingerprints were not computed: the file exceeds 512 MB."));
        }
    }
    analysis.findings.extend(custom.findings(&inspected.head, size, inspected.hashes.as_ref()));
    analysis.findings.sort_by_key(|f| f.level);
    let (score, verdict) = classify(&analysis.findings);
    Ok(Entry { path: relative(root, path), size, analysis, hashes: inspected.hashes, score, verdict })
}

/// Analyse le dossier. Les entrées sont classées du plus grave au moins grave, puis par chemin.
pub fn scan(root: &Path, options: &Options, custom: &Custom, progress: &dyn Fn(ProgressUpdate)) -> Scanned {
    progress(ProgressUpdate::indeterminate(tr("Recherche des fichiers…", "Looking for files…")));
    let (files, walk_stopped) = list_files(root, options.recursive);
    let found = files.len();
    let selected = &files[..found.min(options.max_files)];
    let mut entries = Vec::new();
    let mut unreadable = Vec::new();
    for (index, (path, size)) in selected.iter().enumerate() {
        let shown = relative(root, path);
        progress(ProgressUpdate::new(index as f64 / selected.len().max(1) as f64, tf!("Fichier {} sur {} : {shown}", "File {} of {}: {shown}", index + 1, selected.len())));
        match scan_one(root, path, *size, custom) {
            Ok(entry) => entries.push(entry),
            Err(error) => unreadable.push((shown, error.to_string())),
        }
    }
    entries.sort_by(|a, b| a.verdict.cmp(&b.verdict).then(b.score.cmp(&a.score)).then(a.path.cmp(&b.path)));
    Scanned { entries, unreadable, found, walk_stopped }
}

/// Constat le plus grave d'un fichier (le plus important qui ne soit pas une simple information).
fn main_finding(analysis: &Analysis) -> String {
    analysis
        .findings
        .iter()
        .find(|f| f.level != Level::Info)
        .map_or_else(|| "—".to_string(), |f| tf!("{} : {}", "{}: {}", f.level.label(), f.title))
}

/// Analyse le dossier et présente le rapport.
pub fn run(root: &Path, options: &Options, custom: &Custom, progress: &dyn Fn(ProgressUpdate)) -> Result<Output, UtilityError> {
    let meta = std::fs::metadata(root).map_err(|_| UtilityError::InvalidInput(tr("Dossier introuvable : vérifiez le chemin.", "Folder not found: check the path.").into()))?;
    if !meta.is_dir() {
        return Err(UtilityError::InvalidInput(tr("Ce chemin est un fichier : utilisez le champ « fichier ».", "This path is a file: use the “file” field.").into()));
    }
    let scanned = scan(root, options, custom, progress);
    Ok(report(root, &scanned, options, custom))
}

fn report(root: &Path, scanned: &Scanned, options: &Options, custom: &Custom) -> Output {
    let count = |verdict: Verdict| scanned.entries.iter().filter(|e| e.verdict == verdict).count();
    let mut rows: Vec<(&str, String)> = vec![
        (tr("Dossier", "Folder"), root.display().to_string()),
        (tr("Parcours", "Scan"), if options.recursive { tr("avec les sous-dossiers", "with subfolders").into() } else { tr("ce dossier seulement", "this folder only").into() }),
        (tr("Fichiers analysés", "Files analysed"), scanned.entries.len().to_string()),
        (tr("Très suspects", "Very suspicious"), count(Verdict::VerySuspicious).to_string()),
        (tr("Suspects", "Suspicious"), count(Verdict::Suspicious).to_string()),
        (tr("À vérifier", "To check"), count(Verdict::Check).to_string()),
        (tr("Sans signe inquiétant", "No sign of concern"), count(Verdict::Clean).to_string()),
    ];
    if let Some(first) = scanned.entries.first().filter(|e| e.verdict != Verdict::Clean) {
        rows.push((tr("Fichier le plus inquiétant", "Most worrying file"), tf!("{} (note {}, {})", "{} (score {}, {})", first.path, first.score, first.verdict.label())));
    }
    let skipped = scanned.found.saturating_sub(options.max_files);
    if skipped > 0 {
        rows.push((tr("Fichiers non analysés", "Files not analysed"), tf!("{skipped} : le plafond de {} fichiers est atteint (les premiers par ordre alphabétique sont analysés ; relevez le plafond ou choisissez un sous-dossier)", "{skipped}: the limit of {} files is reached (the first ones in alphabetical order are analysed; raise the limit or choose a subfolder)", options.max_files)));
    }
    if scanned.walk_stopped {
        rows.push((tr("Parcours interrompu", "Scan interrupted"), tr("le dossier contient trop d'éléments ou le parcours a pris trop de temps : choisissez un dossier plus petit", "the folder contains too many items or the scan took too long: choose a smaller folder").into()));
    }
    if !scanned.unreadable.is_empty() {
        let shown: Vec<String> = scanned.unreadable.iter().take(5).map(|(path, why)| tf!("{path} ({why})", "{path} ({why})")).collect();
        rows.push((tr("Fichiers illisibles", "Unreadable files"), tf!("{} : {}", "{}: {}", scanned.unreadable.len(), shown.join(tr(" ; ", "; ")))));
    }
    rows.extend(custom.summary(&scanned.entries.iter().flat_map(|e| e.analysis.findings.clone()).collect::<Vec<_>>()));

    let mut grid = Grid::new(&[tr("Verdict", "Verdict"), tr("Note", "Score"), tr("Fichier", "File"), tr("Type", "Type"), tr("Taille", "Size"), tr("Constat principal", "Main finding"), "SHA-256"]);
    for entry in &scanned.entries {
        grid.push(vec![
            entry.verdict.label().to_string(),
            entry.score.to_string(),
            entry.path.clone(),
            entry.analysis.detected.label.to_string(),
            format_size(entry.size),
            main_finding(&entry.analysis),
            entry.hashes.as_ref().map_or_else(|| tr("non calculée", "not computed").to_string(), |h| h.sha256.clone()),
        ]);
    }
    let note = tr("Mode dossier : chaque fichier est examiné comme en mode fichier (les 16 premiers Mo sont analysés, les empreintes couvrent tout le fichier jusqu'à 512 Mo), sans jamais être ouvert ni exécuté. \
La signature numérique et la marque « téléchargé depuis Internet » ne sont lues qu'en mode fichier. Les liens symboliques et les jonctions ne sont pas suivis. \
Ce n'est pas un antivirus : un dossier sans signe inquiétant n'est pas pour autant sain. Pour voir le détail d'un fichier, relancez l'analyse sur ce seul fichier.", "Folder mode: each file is examined as in file mode (the first 16 MB are analysed, the fingerprints cover the whole file up to 512 MB), without ever being opened or run. The digital signature and the “downloaded from the Internet” mark are only read in file mode. Symbolic links and junctions are not followed. This is not an antivirus: a folder with no sign of concern is not necessarily healthy. To see the details of a file, run the analysis again on that file alone.");
    Output::table(rows).with_grid(grid).with_text(note)
}

#[cfg(test)]
mod tests {
    use super::super::super::disk_tools::walk::testing::{put, scratch};
    use super::super::rules::{parse_known_hashes, parse_rules};
    use super::*;

    const SQL: &[u8] = b"username=admin' OR '1'='1'--&password=x\nid=1 UNION SELECT login, pass FROM users\n'; DROP TABLE users;--\n";

    fn options(recursive: bool, max_files: usize) -> Options {
        Options { recursive, max_files }
    }

    fn quiet() -> impl Fn(ProgressUpdate) {
        |_| {}
    }

    fn tree(name: &str) -> PathBuf {
        let dir = scratch(name);
        put(&dir.join("liste.txt"), b"Liste de courses : pain, lait, oeufs.\n");
        put(&dir.join("requetes.txt"), SQL);
        put(&dir.join("sous").join("notes.txt"), b"Rien a signaler ici.\n");
        put(&dir.join("sous").join("profond").join("autre.txt"), b"Un autre texte tout simple.\n");
        dir
    }

    #[test]
    fn the_whole_folder_is_scanned_and_the_worst_file_comes_first() {
        let dir = tree("scan-all");
        let scanned = scan(&dir, &options(true, 500), &Custom::default(), &quiet());
        assert_eq!(scanned.entries.len(), 4);
        assert_eq!(scanned.found, 4);
        assert!(scanned.unreadable.is_empty());
        assert_eq!(scanned.entries[0].path, "requetes.txt");
        assert!(scanned.entries[0].verdict < Verdict::Clean, "{:?}", scanned.entries[0].verdict);
        // les chemins sont relatifs et séparés par « / » sur tous les systèmes
        assert!(scanned.entries.iter().any(|e| e.path == "sous/profond/autre.txt"));
        // tous les autres sont sans signe inquiétant, classés par chemin
        let rest: Vec<&str> = scanned.entries[1..].iter().map(|e| e.path.as_str()).collect();
        assert_eq!(rest, ["liste.txt", "sous/notes.txt", "sous/profond/autre.txt"]);
        assert!(scanned.entries[1..].iter().all(|e| e.verdict == Verdict::Clean));
        // les empreintes sont bien celles du contenu
        assert_eq!(scanned.entries[1].hashes.as_ref().unwrap().md5.len(), 32);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn without_subfolders_only_the_top_level_is_scanned() {
        let dir = tree("scan-flat");
        let scanned = scan(&dir, &options(false, 500), &Custom::default(), &quiet());
        let names: Vec<&str> = scanned.entries.iter().map(|e| e.path.as_str()).collect();
        assert_eq!(names, ["requetes.txt", "liste.txt"]);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn the_file_cap_keeps_the_first_files_and_counts_the_rest() {
        let dir = tree("scan-cap");
        let scanned = scan(&dir, &options(true, 2), &Custom::default(), &quiet());
        assert_eq!(scanned.entries.len(), 2);
        assert_eq!(scanned.found, 4);
        let output = run(&dir, &options(true, 2), &Custom::default(), &quiet()).unwrap();
        let value = |label: &str| output.table.iter().find(|e| e.label == label).map(|e| e.value.clone());
        assert!(value("Fichiers non analysés").unwrap().starts_with("2 : le plafond de 2 fichiers"));
        assert_eq!(value("Fichiers analysés").as_deref(), Some("2"));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[cfg(unix)]
    #[test]
    fn symbolic_links_are_not_followed() {
        let dir = tree("scan-links");
        let outside = scratch("scan-outside");
        put(&outside.join("secret.txt"), SQL);
        std::os::unix::fs::symlink(&outside, dir.join("lien-dossier")).unwrap();
        std::os::unix::fs::symlink(outside.join("secret.txt"), dir.join("lien-fichier.txt")).unwrap();
        let scanned = scan(&dir, &options(true, 500), &Custom::default(), &quiet());
        assert_eq!(scanned.entries.len(), 4, "{:?}", scanned.entries.iter().map(|e| &e.path).collect::<Vec<_>>());
        let flat = scan(&dir, &options(false, 500), &Custom::default(), &quiet());
        assert_eq!(flat.entries.len(), 2);
        std::fs::remove_dir_all(&dir).ok();
        std::fs::remove_dir_all(&outside).ok();
    }

    #[test]
    fn custom_rules_and_known_hashes_apply_to_every_file() {
        let dir = tree("scan-custom");
        // l'empreinte SHA-256 de "abc"
        put(&dir.join("sous").join("connu.bin"), b"abc");
        let custom = Custom {
            rules: parse_rules("rule Courses { meta: severity = \"medium\" strings: $a = \"pain, lait\" condition: $a }").unwrap(),
            known: parse_known_hashes("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  Fichier de démonstration").unwrap(),
        };
        let scanned = scan(&dir, &options(true, 500), &custom, &quiet());
        assert_eq!(scanned.entries[0].path, "sous/connu.bin", "{:?}", scanned.entries.iter().map(|e| (&e.path, e.verdict)).collect::<Vec<_>>());
        assert_eq!(scanned.entries[0].verdict, Verdict::VerySuspicious);
        assert!(scanned.entries[0].analysis.findings.iter().any(|f| f.title.contains("Fichier de démonstration")));
        let liste = scanned.entries.iter().find(|e| e.path == "liste.txt").unwrap();
        assert!(liste.analysis.findings.iter().any(|f| f.title == "Règle personnalisée « Courses »"));
        assert_eq!(liste.score, 10);
        assert_eq!(liste.verdict, Verdict::Check);

        let output = run(&dir, &options(true, 500), &custom, &quiet()).unwrap();
        let value = |label: &str| output.table.iter().find(|e| e.label == label).map(|e| e.value.clone()).unwrap_or_default();
        assert_eq!(value("Règles personnalisées"), "1 règle(s), 1 déclenchée(s)");
        assert!(value("Empreintes connues").contains("1 dans la liste"), "{}", value("Empreintes connues"));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn the_report_summarises_counts_and_lists_one_row_per_file() {
        let dir = tree("scan-report");
        let output = run(&dir, &options(true, 500), &Custom::default(), &quiet()).unwrap();
        let value = |label: &str| output.table.iter().find(|e| e.label == label).map(|e| e.value.clone()).unwrap_or_default();
        assert_eq!(value("Fichiers analysés"), "4");
        assert_eq!(value("Sans signe inquiétant"), "3");
        assert_eq!(value("Parcours"), "avec les sous-dossiers");
        assert!(value("Fichier le plus inquiétant").starts_with("requetes.txt (note "), "{}", value("Fichier le plus inquiétant"));
        let grid = output.grid.as_ref().expect("tableau");
        assert_eq!(grid.columns, ["Verdict", "Note", "Fichier", "Type", "Taille", "Constat principal", "SHA-256"]);
        assert_eq!(grid.rows.len(), 4);
        assert_eq!(grid.rows[0][2], "requetes.txt");
        assert!(grid.rows[0][5].contains("Injection SQL"), "{}", grid.rows[0][5]);
        assert_eq!(grid.rows[1][5], "—");
        assert_eq!(grid.rows[1][6].len(), 64);
        assert!(output.text.contains("Ce n'est pas un antivirus"));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_file_that_cannot_be_read_is_listed_not_fatal() {
        let dir = tree("scan-gone");
        let ghost = dir.join("disparu.txt");
        assert!(scan_one(&dir, &ghost, 10, &Custom::default()).is_err());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn bad_folders_are_refused() {
        let dir = tree("scan-bad");
        assert!(run(&dir.join("absent"), &options(true, 5), &Custom::default(), &quiet()).is_err());
        assert!(run(&dir.join("liste.txt"), &options(true, 5), &Custom::default(), &quiet()).is_err());
        let empty = scratch("scan-empty");
        let output = run(&empty, &options(true, 5), &Custom::default(), &quiet()).unwrap();
        assert_eq!(output.table.iter().find(|e| e.label == "Fichiers analysés").unwrap().value, "0");
        std::fs::remove_dir_all(&dir).ok();
        std::fs::remove_dir_all(&empty).ok();
    }
}
