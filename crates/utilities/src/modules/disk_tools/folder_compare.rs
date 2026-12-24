//! « Comparateur de dossiers » : compare deux dossiers (sauvegarde et original, deux versions d'un projet) et liste ce qui n'existe
//! que d'un côté ou ce qui diffère. Lecture seule : rien n'est jamais modifié ni supprimé.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use multitool_core::{format_size, Field, Grid, Input, Output, ProgressUpdate, Utility, UtilityError, UtilityInfo};
use serde_json::json;

use super::duplicates::date_of;
use super::walk::{walk_files, Limits};

pub struct FolderCompare;

/// Plafond d'affichage : au-delà, le tableau serait illisible (le total reste exact).
const MAX_ROWS: usize = 3000;
/// Deux dates de modification à moins de 2 s l'une de l'autre sont égales (précision des systèmes de fichiers FAT, copies réseau).
const DATE_TOLERANCE: u64 = 2;

/// Ce que le parcours retient de chaque fichier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Item {
    pub path: PathBuf,
    pub size: u64,
    pub modified: Option<SystemTime>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    OnlyLeft,
    OnlyRight,
    Different,
    Same,
}

impl Utility for FolderCompare {
    fn info(&self) -> UtilityInfo {
        UtilityInfo::new(
            "folder_compare",
            "Comparateur de dossiers",
            "Compare deux dossiers : fichiers présents d'un seul côté, fichiers différents, fichiers identiques. Pratique pour vérifier une sauvegarde ou deux versions d'un projet.",
            "Fichiers",
        )
        .order(30)
    }

    fn fields(&self) -> Vec<Field> {
        vec![
            Field::folder("left", "Premier dossier (l'original)"),
            Field::folder("right", "Second dossier (la copie ou la sauvegarde)"),
            Field::checkbox("content", "Comparer le contenu des fichiers (plus lent, plus fiable que la taille et la date)").default_value(json!(true)),
        ]
    }

    fn run(&self, input: &Input) -> Result<Output, UtilityError> {
        self.run_with_progress(input, &|_| {})
    }

    fn run_with_progress(&self, input: &Input, progress: &dyn Fn(ProgressUpdate)) -> Result<Output, UtilityError> {
        let left = folder(&input.string("left"), "premier")?;
        let right = folder(&input.string("right"), "second")?;
        if left == right {
            return Err(UtilityError::InvalidInput("Choisissez deux dossiers différents.".into()));
        }
        progress(ProgressUpdate::indeterminate("Lecture du premier dossier…"));
        let a = scan(&left, progress);
        progress(ProgressUpdate::indeterminate("Lecture du second dossier…"));
        let b = scan(&right, progress);
        let rows = compare(&a, &b, input.bool("content"), |done, total| {
            progress(ProgressUpdate::new(done as f64 / total.max(1) as f64, format!("Comparaison du contenu : {done} sur {total}")));
        });
        Ok(report(&left, &right, &rows, input.bool("content")))
    }
}

/// Dossier saisi (guillemets retirés) ; erreur si le champ est vide ou si le dossier est introuvable (`which` dit lequel : premier ou second).
fn folder(text: &str, which: &str) -> Result<PathBuf, UtilityError> {
    let text = text.trim().trim_matches('"');
    if text.is_empty() {
        return Err(UtilityError::InvalidInput(format!("Choisissez le {which} dossier.")));
    }
    let path = PathBuf::from(text);
    if path.is_dir() {
        Ok(path)
    } else {
        Err(UtilityError::InvalidInput(format!("Le {which} dossier est introuvable : vérifiez le chemin.")))
    }
}

/// Fichiers d'un dossier, indexés par chemin relatif (séparateur « / » sur tous les systèmes).
pub fn scan(root: &Path, progress: &dyn Fn(ProgressUpdate)) -> BTreeMap<String, Item> {
    let mut items = BTreeMap::new();
    walk_files(
        root,
        &Limits::default(),
        |path, size, meta| {
            if let Ok(relative) = path.strip_prefix(root) {
                let key = relative.components().map(|c| c.as_os_str().to_string_lossy().into_owned()).collect::<Vec<_>>().join("/");
                items.insert(key, Item { path: path.to_path_buf(), size, modified: meta.modified().ok() });
            }
        },
        |stats| progress(ProgressUpdate::indeterminate(format!("{} fichiers lus…", stats.files))),
    );
    items
}

/// Compare deux listes. Avec `content`, deux fichiers de même taille sont comparés octet par octet ; sans, la taille et la date suffisent.
/// `on_progress(fait, total)` suit la comparaison du contenu.
pub fn compare(
    a: &BTreeMap<String, Item>,
    b: &BTreeMap<String, Item>,
    content: bool,
    on_progress: impl Fn(usize, usize),
) -> Vec<(String, Status)> {
    let both = a.keys().filter(|k| b.contains_key(*k)).count();
    let mut checked = 0;
    let mut rows = Vec::new();
    for (key, left) in a {
        let Some(right) = b.get(key) else {
            rows.push((key.clone(), Status::OnlyLeft));
            continue;
        };
        let same = left.size == right.size
            && if content {
                checked += 1;
                if checked % 20 == 0 {
                    on_progress(checked, both);
                }
                same_content(&left.path, &right.path)
            } else {
                same_date(left.modified, right.modified)
            };
        rows.push((key.clone(), if same { Status::Same } else { Status::Different }));
    }
    rows.extend(b.keys().filter(|k| !a.contains_key(*k)).map(|k| (k.clone(), Status::OnlyRight)));
    rows.sort_by(|x, y| x.0.cmp(&y.0));
    rows
}

/// Vrai si deux dates de modification sont connues et proches (tolérance de quelques secondes, utile entre systèmes de fichiers différents).
fn same_date(a: Option<SystemTime>, b: Option<SystemTime>) -> bool {
    match (a, b) {
        (Some(a), Some(b)) => {
            let gap = a.duration_since(b).or_else(|e| Ok::<_, ()>(e.duration())).unwrap_or_default();
            gap.as_secs() <= DATE_TOLERANCE
        }
        _ => false,
    }
}

/// Octet par octet, en s'arrêtant à la première différence ; un fichier illisible compte comme différent.
pub fn same_content(a: &Path, b: &Path) -> bool {
    let (Ok(mut fa), Ok(mut fb)) = (File::open(a), File::open(b)) else { return false };
    let (mut ba, mut bb) = (vec![0u8; 128 * 1024], vec![0u8; 128 * 1024]);
    loop {
        let (Some(na), Some(nb)) = (fill(&mut fa, &mut ba), fill(&mut fb, &mut bb)) else { return false };
        if na != nb || ba[..na] != bb[..nb] {
            return false;
        }
        if na == 0 {
            return true;
        }
    }
}

/// Remplit le tampon autant que possible (une lecture peut renvoyer moins que demandé) ; `None` en cas d'erreur.
fn fill(file: &mut File, buffer: &mut [u8]) -> Option<usize> {
    let mut total = 0;
    while total < buffer.len() {
        match file.read(&mut buffer[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(_) => return None,
        }
    }
    Some(total)
}

/// Présente la comparaison : verdict, compteurs (seulement à gauche, seulement à droite, différents, identiques) et tableau fichier par fichier.
fn report(left: &Path, right: &Path, rows: &[(String, Status)], content: bool) -> Output {
    let count = |wanted: Status| rows.iter().filter(|(_, s)| *s == wanted).count();
    let (only_left, only_right, different, same) = (count(Status::OnlyLeft), count(Status::OnlyRight), count(Status::Different), count(Status::Same));
    let verdict = if only_left + only_right + different == 0 {
        "les deux dossiers sont identiques".to_string()
    } else {
        format!("{} différence(s)", only_left + only_right + different)
    };
    let table = vec![
        ("Premier dossier".to_string(), left.display().to_string()),
        ("Second dossier".into(), right.display().to_string()),
        ("Seulement dans le premier".into(), only_left.to_string()),
        ("Seulement dans le second".into(), only_right.to_string()),
        ("Différents".into(), different.to_string()),
        ("Identiques".into(), same.to_string()),
        ("Verdict".into(), verdict),
    ];
    let mut grid = Grid::new(&["Statut", "Fichier", "Taille (premier)", "Taille (second)", "Modifié (premier)", "Modifié (second)"]);
    let mut shown = 0;
    for (key, status) in rows.iter().filter(|(_, s)| *s != Status::Same) {
        if shown >= MAX_ROWS {
            break;
        }
        shown += 1;
        let info = |root: &Path| std::fs::metadata(root.join(key)).ok().map(|m| (format_size(m.len()), date_of(m.modified().ok())));
        let (la, lb) = (info(left), info(right));
        let cell = |v: &Option<(String, String)>, size: bool| v.as_ref().map_or("—".to_string(), |(s, d)| if size { s.clone() } else { d.clone() });
        grid.push(vec![
            match status {
                Status::OnlyLeft => "Seulement dans le premier",
                Status::OnlyRight => "Seulement dans le second",
                _ => "Différent",
            }
            .into(),
            key.clone(),
            cell(&la, true),
            cell(&lb, true),
            cell(&la, false),
            cell(&lb, false),
        ]);
    }
    let mut output = Output::table(table);
    if shown > 0 {
        output = output.with_grid(grid);
    }
    let mut note = String::from(if content {
        "Les fichiers de même taille ont été comparés octet par octet. "
    } else {
        "Sans comparaison du contenu, deux fichiers sont déclarés identiques s'ils ont la même taille et la même date (à 2 s près). "
    });
    note.push_str("Les liens symboliques sont ignorés, les dossiers vides aussi. Cet outil ne modifie rien.");
    if rows.iter().filter(|(_, s)| *s != Status::Same).count() > MAX_ROWS {
        note.push_str(&format!(" Seules les {MAX_ROWS} premières différences sont listées."));
    }
    output.with_text(note)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn tree(files: &[(&str, &str)]) -> tempdir::Dir {
        let dir = tempdir::Dir::new();
        for (name, content) in files {
            let path = dir.0.join(name);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, content).unwrap();
        }
        dir
    }

    /// Dossier temporaire supprimé à la fin du test.
    mod tempdir {
        use std::path::PathBuf;
        use std::sync::atomic::{AtomicUsize, Ordering};
        pub struct Dir(pub PathBuf);
        impl Dir {
            pub fn new() -> Self {
                static N: AtomicUsize = AtomicUsize::new(0);
                let path = std::env::temp_dir().join(format!("mt-compare-{}-{}", std::process::id(), N.fetch_add(1, Ordering::Relaxed)));
                std::fs::create_dir_all(&path).unwrap();
                Dir(path)
            }
        }
        impl Drop for Dir {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
    }

    fn status_of(rows: &[(String, Status)], name: &str) -> Status {
        rows.iter().find(|(k, _)| k == name).unwrap().1
    }

    #[test]
    fn each_kind_of_difference_is_told_apart() {
        let a = tree(&[("same.txt", "abc"), ("sub/changed.txt", "AAAA"), ("only_a.txt", "x"), ("size.txt", "12")]);
        let b = tree(&[("same.txt", "abc"), ("sub/changed.txt", "AAAB"), ("only_b.txt", "y"), ("size.txt", "123")]);
        let (sa, sb) = (scan(&a.0, &|_| {}), scan(&b.0, &|_| {}));
        let rows = compare(&sa, &sb, true, |_, _| {});
        assert_eq!(status_of(&rows, "same.txt"), Status::Same);
        assert_eq!(status_of(&rows, "sub/changed.txt"), Status::Different); // même taille, contenu différent
        assert_eq!(status_of(&rows, "size.txt"), Status::Different);
        assert_eq!(status_of(&rows, "only_a.txt"), Status::OnlyLeft);
        assert_eq!(status_of(&rows, "only_b.txt"), Status::OnlyRight);
        assert_eq!(rows.len(), 5);
    }

    #[test]
    fn without_content_check_size_and_date_decide() {
        let a = tree(&[("f.txt", "AAAA")]);
        let b = tree(&[("f.txt", "AAAB")]);
        let (sa, mut sb) = (scan(&a.0, &|_| {}), scan(&b.0, &|_| {}));
        sb.get_mut("f.txt").unwrap().modified = sa["f.txt"].modified; // mêmes taille et date : jugés identiques
        assert_eq!(status_of(&compare(&sa, &sb, false, |_, _| {}), "f.txt"), Status::Same);
        assert_eq!(status_of(&compare(&sa, &sb, true, |_, _| {}), "f.txt"), Status::Different);
        sb.get_mut("f.txt").unwrap().modified = sa["f.txt"].modified.map(|t| t + std::time::Duration::from_secs(60));
        assert_eq!(status_of(&compare(&sa, &sb, false, |_, _| {}), "f.txt"), Status::Different);
    }

    #[test]
    fn the_report_counts_and_lists_only_the_differences() {
        let a = tree(&[("same.txt", "abc"), ("gone.txt", "x")]);
        let b = tree(&[("same.txt", "abc"), ("new.txt", "yy")]);
        let output = FolderCompare
            .run(&Input::new().with("left", a.0.to_string_lossy().as_ref()).with("right", b.0.to_string_lossy().as_ref()).with("content", true))
            .unwrap();
        let get = |label: &str| output.table.iter().find(|e| e.label == label).unwrap().value.clone();
        assert_eq!(get("Seulement dans le premier"), "1");
        assert_eq!(get("Seulement dans le second"), "1");
        assert_eq!(get("Identiques"), "1");
        assert_eq!(get("Verdict"), "2 différence(s)");
        let grid = output.grid.unwrap();
        assert_eq!(grid.rows.len(), 2);
        assert_eq!(grid.rows[0][1], "gone.txt");
        assert_eq!(grid.rows[0][3], "—");
        let same = FolderCompare.run(&Input::new().with("left", a.0.to_string_lossy().as_ref()).with("right", a.0.to_string_lossy().as_ref()));
        assert!(same.is_err()); // le même dossier deux fois
    }

    #[test]
    fn identical_folders_and_bad_input_are_handled() {
        let a = tree(&[("x/y.txt", "1")]);
        let b = tree(&[("x/y.txt", "1")]);
        let output = FolderCompare
            .run(&Input::new().with("left", a.0.to_string_lossy().as_ref()).with("right", b.0.to_string_lossy().as_ref()).with("content", true))
            .unwrap();
        assert!(output.table.iter().any(|e| e.label == "Verdict" && e.value.contains("identiques")));
        assert!(output.grid.is_none());
        assert!(FolderCompare.run(&Input::new().with("left", "").with("right", "x")).is_err());
        assert!(FolderCompare.run(&Input::new().with("left", "/nope-1").with("right", "/nope-2")).is_err());
    }

    #[test]
    fn content_comparison_handles_large_and_unreadable_files() {
        let big: String = "0123456789".repeat(40_000);
        let a = tree(&[("big.bin", &big)]);
        let mut changed = big.clone();
        changed.replace_range(399_990..399_991, "X");
        let b = tree(&[("big.bin", &changed)]);
        assert!(same_content(&a.0.join("big.bin"), &a.0.join("big.bin")));
        assert!(!same_content(&a.0.join("big.bin"), &b.0.join("big.bin")));
        assert!(!same_content(&a.0.join("big.bin"), &a.0.join("absent.bin")));
    }
}
