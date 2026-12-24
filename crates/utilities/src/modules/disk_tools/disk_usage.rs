//! « Analyseur d'espace disque » : ce qui remplit un dossier ou un disque, dossier par dossier,
//! avec descente dans un sous-dossier d'un clic.

use std::path::{Path, PathBuf};

use multitool_core::{
    format_size, Field, Input, Output, ProgressUpdate, ResultAction, Selection, Utility,
    UtilityError, UtilityInfo,
};

use super::walk::{home_dir, is_link, walk_files, Limits, WalkStats};

pub struct DiskUsage;

const LARGEST: usize = 10;

impl Utility for DiskUsage {
    fn info(&self) -> UtilityInfo {
        UtilityInfo::new(
            "disk_usage",
            "Analyseur d'espace disque",
            "Montre ce qui occupe la place dans un dossier ou un disque, du plus gros au plus petit, et permet de descendre dans les sous-dossiers.",
            "Fichiers",
        ).order(10)
    }

    fn fields(&self) -> Vec<Field> {
        let mut folder = Field::folder("folder", "Dossier ou disque à analyser");
        if let Some(home) = home_dir() {
            folder = folder.default_value(serde_json::json!(home.to_string_lossy()));
        }
        vec![folder]
    }

    fn run(&self, input: &Input) -> Result<Output, UtilityError> {
        self.run_with_progress(input, &|_| {})
    }

    fn run_with_progress(
        &self,
        input: &Input,
        progress: &dyn Fn(ProgressUpdate),
    ) -> Result<Output, UtilityError> {
        let text = input.string("folder");
        let root = PathBuf::from(text.trim().trim_matches('"'));
        if text.trim().is_empty() {
            return Err(UtilityError::InvalidInput("Choisissez le dossier ou le disque à analyser.".into()));
        }
        if !root.is_dir() {
            return Err(UtilityError::InvalidInput("Dossier introuvable : vérifiez le chemin.".into()));
        }
        Ok(report(&analyze(&root, progress)))
    }

    fn result_action(
        &self,
        action: &str,
        keys: &[String],
        context: &str,
        _input: &Input,
        progress: &dyn Fn(ProgressUpdate),
    ) -> Result<Output, UtilityError> {
        let target = match action {
            "open" => {
                let [key] = keys else {
                    return Err(UtilityError::InvalidInput("Cochez un seul dossier.".into()));
                };
                let path = key.strip_prefix("dir:").ok_or_else(|| {
                    UtilityError::InvalidInput("Cochez un dossier (pas un fichier) pour l'ouvrir.".into())
                })?;
                PathBuf::from(path)
            }
            "parent" => Path::new(context)
                .parent()
                .map(Path::to_path_buf)
                .ok_or_else(|| UtilityError::InvalidInput("Ce dossier n'a pas de dossier parent.".into()))?,
            "refresh" => PathBuf::from(context),
            other => return Err(UtilityError::NotFound(format!("action « {other} »"))),
        };
        if !target.is_dir() {
            return Err(UtilityError::Failed("Ce dossier n'existe plus.".into()));
        }
        Ok(report(&analyze(&target, progress)))
    }
}

#[derive(Debug, Clone)]
pub struct Item {
    pub path: PathBuf,
    pub is_dir: bool,
    pub size: u64,
}

/// Catégorie d'un fichier d'après son extension.
pub fn kind_of(path: &Path) -> &'static str {
    let ext = path.extension().map(|e| e.to_string_lossy().to_lowercase()).unwrap_or_default();
    match ext.as_str() {
        "mp4" | "mkv" | "avi" | "mov" | "wmv" | "flv" | "webm" | "m4v" => "Vidéos",
        "jpg" | "jpeg" | "png" | "gif" | "bmp" | "tif" | "tiff" | "webp" | "heic" | "raw" | "cr2" | "nef" | "svg" | "psd" => "Images",
        "mp3" | "flac" | "wav" | "aac" | "ogg" | "m4a" | "wma" => "Musique",
        "zip" | "7z" | "rar" | "tar" | "gz" | "bz2" | "xz" | "iso" | "img" | "dmg" => "Archives et images disque",
        "pdf" | "doc" | "docx" | "xls" | "xlsx" | "ppt" | "pptx" | "odt" | "ods" | "txt" | "md" | "csv" | "epub" => "Documents",
        "exe" | "msi" | "dll" | "so" | "app" | "deb" | "rpm" | "appimage" | "apk" => "Programmes",
        "rs" | "js" | "ts" | "py" | "java" | "c" | "cpp" | "h" | "go" | "rb" | "php" | "html" | "css" | "json" | "xml" | "log" => "Code et journaux",
        _ => "Autres",
    }
}

const OLD_BIG: u64 = 100 * 1024 * 1024;
const ONE_YEAR: u64 = 365 * 86_400;

#[derive(Debug)]
pub struct Analysis {
    /// Taille et nombre de fichiers par catégorie.
    pub kinds: Vec<(&'static str, u64, u64)>,
    /// Gros fichiers (plus de 100 Mo) non modifiés depuis plus d'un an : (chemin, taille, âge en jours).
    pub old_big: Vec<(PathBuf, u64, u64)>,
    pub root: PathBuf,
    /// Contenu direct du dossier, du plus gros au plus petit (les fichiers sont regroupés).
    pub items: Vec<Item>,
    pub total: u64,
    pub stats: WalkStats,
    pub largest_files: Vec<(PathBuf, u64)>,
}

/// Compteurs et « plus gros fichiers » mis à jour pendant le parcours.
#[derive(Default)]
struct Collector {
    kinds: std::collections::HashMap<&'static str, (u64, u64)>,
    old_big: Vec<(PathBuf, u64, u64)>,
    stats: WalkStats,
    largest: Vec<(PathBuf, u64)>,
}

impl Collector {
    /// Classe un fichier par catégorie et repère les gros fichiers anciens.
    fn note_file(&mut self, path: &Path, len: u64, modified: Option<std::time::SystemTime>) {
        let slot = self.kinds.entry(kind_of(path)).or_insert((0, 0));
        slot.0 += len;
        slot.1 += 1;
        if len >= OLD_BIG {
            let age = modified.and_then(|m| std::time::SystemTime::now().duration_since(m).ok()).map_or(0, |d| d.as_secs());
            if age >= ONE_YEAR {
                self.old_big.push((path.to_path_buf(), len, age / 86_400));
            }
        }
    }

    /// Retient un gros fichier ; la liste est élaguée régulièrement pour ne garder que les plus gros.
    fn note_large(&mut self, path: PathBuf, len: u64) {
        self.largest.push((path, len));
        if self.largest.len() > 400 {
            self.largest.sort_by_key(|item| std::cmp::Reverse(item.1));
            self.largest.truncate(LARGEST);
        }
    }

    /// Taille totale du dossier `dir`.
    fn scan_dir(&mut self, dir: &Path, progress: &dyn Fn(ProgressUpdate)) -> u64 {
        let mut size = 0u64;
        let mut seen: Vec<(PathBuf, u64)> = Vec::new();
        let mut classified: Vec<(PathBuf, u64, Option<std::time::SystemTime>)> = Vec::new();
        let before = self.stats.files;
        let name = dir
            .file_name()
            .map_or_else(|| dir.display().to_string(), |n| n.to_string_lossy().into_owned());
        let part = walk_files(
            dir,
            &Limits::default(),
            |path, len, meta| {
                size += len;
                classified.push((path.to_path_buf(), len, meta.modified().ok()));
                if len > 1_000_000 {
                    seen.push((path.to_path_buf(), len));
                }
            },
            |s| progress(ProgressUpdate::indeterminate(format!("Analyse de {name} : {} fichiers vus", before + s.files))),
        );
        for (path, len) in seen {
            self.note_large(path, len);
        }
        for (path, len, modified) in classified {
            self.note_file(&path, len, modified);
        }
        self.stats.files += part.files;
        self.stats.folders += part.folders;
        self.stats.unreadable += part.unreadable;
        self.stats.truncated |= part.truncated;
        size
    }
}

/// Mesure la taille de chaque élément du dossier (récursivement) avec la progression, et garde les plus gros fichiers.
pub fn analyze(root: &Path, progress: &dyn Fn(ProgressUpdate)) -> Analysis {
    let mut collector = Collector::default();
    let mut items: Vec<Item> = Vec::new();
    let (mut loose_files, mut loose_size) = (0u64, 0u64);

    match std::fs::read_dir(root) {
        Ok(entries) => {
            for entry in entries.flatten() {
                let path = entry.path();
                let Ok(meta) = std::fs::symlink_metadata(&path) else {
                    collector.stats.unreadable += 1;
                    continue;
                };
                if is_link(&meta) {
                    continue;
                }
                if meta.is_dir() {
                    let size = collector.scan_dir(&path, progress);
                    items.push(Item { path, is_dir: true, size });
                } else if meta.is_file() {
                    loose_files += 1;
                    loose_size += meta.len();
                    collector.stats.files += 1;
                    collector.note_file(&path, meta.len(), meta.modified().ok());
                    collector.note_large(path, meta.len());
                }
            }
        }
        Err(_) => collector.stats.unreadable += 1,
    }
    if loose_files > 0 {
        items.push(Item {
            path: root.join(if loose_files == 1 { "(1 fichier directement ici)".to_string() } else { format!("({loose_files} fichiers directement ici)") }),
            is_dir: false,
            size: loose_size,
        });
    }
    items.sort_by(|a, b| b.size.cmp(&a.size).then_with(|| a.path.cmp(&b.path)));
    let mut largest = collector.largest;
    largest.sort_by_key(|item| std::cmp::Reverse(item.1));
    largest.truncate(LARGEST);
    let total = items.iter().map(|i| i.size).sum();
    let mut kinds: Vec<(&'static str, u64, u64)> = collector.kinds.into_iter().map(|(k, (size, count))| (k, size, count)).collect();
    kinds.sort_by_key(|k| std::cmp::Reverse(k.1));
    let mut old_big = collector.old_big;
    old_big.sort_by_key(|f| std::cmp::Reverse(f.1));
    old_big.truncate(LARGEST);
    Analysis { kinds, old_big, root: root.to_path_buf(), items, total, stats: collector.stats, largest_files: largest }
}

/// Présente le contenu du dossier trié par taille (part du total, type), avec les plus gros fichiers.
fn report(analysis: &Analysis) -> Output {
    let mut selection = Selection::new(
        &format!("Contenu de {}", analysis.root.display()),
        &["Élément", "Taille", "Part", "Type"],
    );
    selection.context = analysis.root.to_string_lossy().into_owned();
    selection.empty_message = "Ce dossier est vide.".into();
    for item in &analysis.items {
        let share = if analysis.total == 0 { 0.0 } else { item.size as f64 * 100.0 / analysis.total as f64 };
        let name = item
            .path
            .file_name()
            .map_or_else(|| item.path.display().to_string(), |n| n.to_string_lossy().into_owned());
        let key = if item.is_dir { format!("dir:{}", item.path.display()) } else { format!("file:{}", item.path.display()) };
        selection.push(
            key,
            vec![
                name,
                format_size(item.size),
                format!("{share:.1} %").replace('.', ","),
                if item.is_dir { "Dossier" } else { "Fichiers" }.into(),
            ],
            false,
        );
    }
    selection.actions = vec![
        ResultAction::new("open", "Ouvrir le dossier coché").selecting(1, Some(1)),
        ResultAction::new("parent", "Dossier parent"),
        ResultAction::new("refresh", "Actualiser"),
    ];
    let mut rows = vec![
        ("Dossier analysé".to_string(), analysis.root.display().to_string()),
        ("Taille totale".to_string(), format_size(analysis.total)),
        ("Fichiers".to_string(), analysis.stats.files.to_string()),
        ("Dossiers".to_string(), analysis.stats.folders.to_string()),
    ];
    if analysis.stats.unreadable > 0 {
        rows.push(("Éléments illisibles (droits)".into(), analysis.stats.unreadable.to_string()));
    }
    let mut text = String::new();
    if analysis.stats.truncated {
        text.push_str("Analyse interrompue (dossier énorme) : les tailles sont partielles.\n");
    }
    if !analysis.largest_files.is_empty() {
        text.push_str("Les plus gros fichiers :\n");
        for (path, size) in &analysis.largest_files {
            text.push_str(&format!("  {:>9}  {}\n", format_size(*size), path.display()));
        }
    }
    if analysis.total > 0 && !analysis.kinds.is_empty() {
        text.push_str("Par type de fichier :\n");
        for (kind, size, count) in &analysis.kinds {
            let share = *size as f64 * 100.0 / analysis.total as f64;
            text.push_str(&format!("  {:<28} {:>9}  {:>5} %  ({count} fichier(s))\n", kind, format_size(*size), format!("{share:.0}")));
        }
    }
    if !analysis.old_big.is_empty() {
        let total: u64 = analysis.old_big.iter().map(|f| f.1).sum();
        text.push_str(&format!("Gros fichiers (plus de 100 Mo) non modifiés depuis plus d'un an, {} à récupérer peut-être :\n", format_size(total)));
        for (path, size, days) in &analysis.old_big {
            text.push_str(&format!("  {:>9}  {} j  {}\n", format_size(*size), days, path.display()));
        }
    }
    Output::table(rows).with_selection(selection).with_text(text.trim_end())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::modules::disk_tools::walk::testing::{put, scratch};

    #[test]
    fn sizes_are_summed_and_sorted_biggest_first() {
        let root = scratch("usage");
        put(&root.join("grand/a.bin"), &[0; 5000]);
        put(&root.join("grand/sous/b.bin"), &[0; 3000]);
        put(&root.join("petit/c.bin"), &[0; 100]);
        put(&root.join("vrac1.txt"), &[0; 50]);
        put(&root.join("vrac2.txt"), &[0; 50]);
        let analysis = analyze(&root, &|_| {});
        let names: Vec<String> = analysis.items.iter().map(|i| i.path.file_name().unwrap().to_string_lossy().into_owned()).collect();
        assert_eq!(names[0], "grand");
        assert_eq!(analysis.items[0].size, 8000);
        assert_eq!(analysis.total, 8200);
        assert_eq!(analysis.stats.files, 5);
        assert!(names.iter().any(|n| n.contains("2 fichiers")));
        assert!(analysis.largest_files.iter().all(|f| f.1 > 1_000_000) || analysis.largest_files.len() <= 10);
    }

    #[test]
    fn links_are_not_followed() {
        #[cfg(unix)]
        {
            let root = scratch("links");
            let other = scratch("links-target");
            put(&other.join("gros.bin"), &[0; 9000]);
            std::os::unix::fs::symlink(&other, root.join("lien")).unwrap();
            put(&root.join("reel.bin"), &[0; 10]);
            assert_eq!(analyze(&root, &|_| {}).total, 10);
        }
    }

    #[test]
    fn drilling_down_and_back_up_through_actions() {
        let root = scratch("drill");
        put(&root.join("a/b/c.bin"), &[0; 123]);
        let first = DiskUsage.run(&Input::new().with("folder", root.to_string_lossy().as_ref())).unwrap();
        let selection = first.selection.unwrap();
        assert_eq!(selection.rows[0].cells[0], "a");
        let key = selection.rows[0].key.clone();
        let into = DiskUsage.result_action("open", &[key], &selection.context, &Input::new(), &|_| {}).unwrap();
        assert!(into.table[0].value.ends_with("a"));
        let sel = into.selection.unwrap();
        assert_eq!(sel.rows[0].cells[0], "b");
        let back = DiskUsage.result_action("parent", &[], &sel.context, &Input::new(), &|_| {}).unwrap();
        assert_eq!(back.table[0].value, root.display().to_string());
        // Un fichier ne s'ouvre pas.
        assert!(DiskUsage.result_action("open", &["file:/x".into()], "", &Input::new(), &|_| {}).is_err());
        assert!(DiskUsage.run(&Input::new().with("folder", "/chemin/inexistant")).is_err());
        assert!(DiskUsage.run(&Input::new().with("folder", "")).is_err());
    }

    #[test]
    fn files_are_classified_by_type() {
        assert_eq!(kind_of(Path::new("a/film.MKV")), "Vidéos");
        assert_eq!(kind_of(Path::new("photo.jpeg")), "Images");
        assert_eq!(kind_of(Path::new("sauvegarde.zip")), "Archives et images disque");
        assert_eq!(kind_of(Path::new("sans-extension")), "Autres");
        let root = scratch("kinds");
        put(&root.join("v/film.mp4"), &[0; 4000]);
        put(&root.join("v/notes.txt"), &[0; 100]);
        put(&root.join("img.png"), &[0; 500]);
        let analysis = analyze(&root, &|_| {});
        assert_eq!(analysis.kinds[0], ("Vidéos", 4000, 1));
        assert!(analysis.kinds.iter().any(|k| k.0 == "Images" && k.1 == 500));
        assert!(analysis.old_big.is_empty());
        let out = report(&analysis);
        assert!(out.text.contains("Par type de fichier"));
        assert!(out.text.contains("Vidéos"));
    }

    #[test]
    fn old_big_files_are_spotted() {
        let root = scratch("oldbig");
        let old = root.join("ancien.iso");
        let recent = root.join("recent.iso");
        for f in [&old, &recent] {
            let file = std::fs::File::create(f).unwrap();
            file.set_len(120 * 1024 * 1024).unwrap();
        }
        let two_years = std::time::SystemTime::now() - std::time::Duration::from_secs(2 * 365 * 86_400);
        std::fs::File::options().write(true).open(&old).unwrap().set_modified(two_years).unwrap();
        let analysis = analyze(&root, &|_| {});
        assert_eq!(analysis.old_big.len(), 1);
        assert!(analysis.old_big[0].0.ends_with("ancien.iso"));
        assert!(analysis.old_big[0].2 >= 730);
        assert!(report(&analysis).text.contains("non modifiés depuis plus d'un an"));
    }
}
