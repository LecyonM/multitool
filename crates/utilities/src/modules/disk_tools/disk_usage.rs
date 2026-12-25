//! « Analyseur d'espace disque » : ce qui remplit un dossier ou un disque, dossier par dossier,
//! avec descente dans un sous-dossier d'un clic.

use std::path::{Path, PathBuf};

use std::collections::HashMap;

use multitool_core::i18n::tr;
use multitool_core::tf;
use multitool_core::i18n::LocalDecimal;
use multitool_core::{
    format_size, Field, Input, Output, ProgressUpdate, ResultAction, Selection, Treemap,
    TreemapNode, Utility, UtilityError, UtilityInfo,
};

use super::walk::{home_dir, is_link, walk_files, Limits, WalkStats};

pub struct DiskUsage;

const LARGEST: usize = 10;
/// Rectangles du premier niveau de la carte (le reste est regroupé) et rectangles par dossier.
const MAP_TOP: usize = 30;
const MAP_CHILDREN: usize = 10;

impl Utility for DiskUsage {
    fn info(&self) -> UtilityInfo {
        UtilityInfo::new(
            "disk_usage",
            tr("Analyseur d'espace disque", "Disk space analyser"),
            tr("Montre ce qui occupe la place dans un dossier ou un disque, du plus gros au plus petit, et permet de descendre dans les sous-dossiers.", "Shows what takes up the space in a folder or a disk, from the biggest to the smallest, and lets you drill down into the subfolders."),
            tr("Fichiers", "Files"),
        ).order(10)
    }

    fn fields(&self) -> Vec<Field> {
        let mut folder = Field::folder("folder", tr("Dossier ou disque à analyser", "Folder or disk to analyse"));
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
            return Err(UtilityError::InvalidInput(tr("Choisissez le dossier ou le disque à analyser.", "Choose the folder or disk to analyse.").into()));
        }
        if !root.is_dir() {
            return Err(UtilityError::InvalidInput(tr("Dossier introuvable : vérifiez le chemin.", "Folder not found: check the path.").into()));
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
                    return Err(UtilityError::InvalidInput(tr("Cochez un seul dossier.", "Tick a single folder.").into()));
                };
                let path = key.strip_prefix("dir:").ok_or_else(|| {
                    UtilityError::InvalidInput(tr("Cochez un dossier (pas un fichier) pour l'ouvrir.", "Tick a folder (not a file) to open it.").into())
                })?;
                PathBuf::from(path)
            }
            "parent" => Path::new(context)
                .parent()
                .map(Path::to_path_buf)
                .ok_or_else(|| UtilityError::InvalidInput(tr("Ce dossier n'a pas de dossier parent.", "This folder has no parent folder.").into()))?,
            "refresh" => PathBuf::from(context),
            other => return Err(UtilityError::NotFound(tf!("action « {other} »", "action “{other}”"))),
        };
        if !target.is_dir() {
            return Err(UtilityError::Failed(tr("Ce dossier n'existe plus.", "This folder no longer exists.").into()));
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
        "mp4" | "mkv" | "avi" | "mov" | "wmv" | "flv" | "webm" | "m4v" => tr("Vidéos", "Videos"),
        "jpg" | "jpeg" | "png" | "gif" | "bmp" | "tif" | "tiff" | "webp" | "heic" | "raw" | "cr2" | "nef" | "svg" | "psd" => tr("Images", "Images"),
        "mp3" | "flac" | "wav" | "aac" | "ogg" | "m4a" | "wma" => tr("Musique", "Music"),
        "zip" | "7z" | "rar" | "tar" | "gz" | "bz2" | "xz" | "iso" | "img" | "dmg" => tr("Archives et images disque", "Archives and disc images"),
        "pdf" | "doc" | "docx" | "xls" | "xlsx" | "ppt" | "pptx" | "odt" | "ods" | "txt" | "md" | "csv" | "epub" => tr("Documents", "Documents"),
        "exe" | "msi" | "dll" | "so" | "app" | "deb" | "rpm" | "appimage" | "apk" => tr("Programmes", "Programs"),
        "rs" | "js" | "ts" | "py" | "java" | "c" | "cpp" | "h" | "go" | "rb" | "php" | "html" | "css" | "json" | "xml" | "log" => tr("Code et journaux", "Code and logs"),
        _ => other_kind(),
    }
}

/// Type des fichiers qui ne sont dans aucune famille (et couleur des éléments regroupés sur la carte).
fn other_kind() -> &'static str {
    tr("Autres", "Other")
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
    /// Carte en rectangles du contenu (absente si le dossier est vide).
    pub treemap: Option<Treemap>,
}

/// Un élément du premier niveau d'un sous-dossier, avec la répartition de sa taille par type de fichier.
#[derive(Debug, Default)]
struct Child {
    name: String,
    size: u64,
    is_dir: bool,
    kinds: HashMap<&'static str, u64>,
}

impl Child {
    /// Type qui occupe le plus de place (à égalité, l'ordre alphabétique, pour un résultat stable).
    fn dominant(&self) -> &'static str {
        dominant_kind(&self.kinds)
    }
}

fn dominant_kind(kinds: &HashMap<&'static str, u64>) -> &'static str {
    kinds
        .iter()
        .max_by(|a, b| a.1.cmp(b.1).then_with(|| b.0.cmp(a.0)))
        .map_or(other_kind(), |(kind, _)| kind)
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

    /// Taille totale du dossier `dir` et son contenu direct (pour la carte).
    fn scan_dir(&mut self, dir: &Path, progress: &dyn Fn(ProgressUpdate)) -> (u64, Vec<Child>) {
        let mut size = 0u64;
        let mut children: HashMap<std::ffi::OsString, Child> = HashMap::new();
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
                if let Some(relative) = path.strip_prefix(dir).ok().filter(|r| r.components().next().is_some()) {
                    let mut parts = relative.components();
                    let first = parts.next().map(|c| c.as_os_str().to_os_string()).unwrap_or_default();
                    let is_dir = parts.next().is_some();
                    let child = children.entry(first.clone()).or_insert_with(|| Child {
                        name: first.to_string_lossy().into_owned(),
                        is_dir,
                        ..Child::default()
                    });
                    child.size += len;
                    *child.kinds.entry(kind_of(path)).or_insert(0) += len;
                }
                classified.push((path.to_path_buf(), len, meta.modified().ok()));
                if len > 1_000_000 {
                    seen.push((path.to_path_buf(), len));
                }
            },
            |s| progress(ProgressUpdate::indeterminate(tf!("Analyse de {name} : {} fichiers vus", "Analysing {name}: {} files seen", before + s.files))),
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
        let mut children: Vec<Child> = children.into_values().collect();
        children.sort_by(|a, b| b.size.cmp(&a.size).then_with(|| a.name.cmp(&b.name)));
        (size, children)
    }
}

/// Mesure la taille de chaque élément du dossier (récursivement) avec la progression, et garde les plus gros fichiers.
pub fn analyze(root: &Path, progress: &dyn Fn(ProgressUpdate)) -> Analysis {
    let mut collector = Collector::default();
    let mut items: Vec<Item> = Vec::new();
    let mut contents: HashMap<PathBuf, Vec<Child>> = HashMap::new();
    let mut loose: Vec<(PathBuf, u64)> = Vec::new();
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
                    let (size, children) = collector.scan_dir(&path, progress);
                    contents.insert(path.clone(), children);
                    items.push(Item { path, is_dir: true, size });
                } else if meta.is_file() {
                    loose_files += 1;
                    loose_size += meta.len();
                    loose.push((path.clone(), meta.len()));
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
            path: root.join(if loose_files == 1 { tr("(1 fichier directement ici)", "(1 file directly here)").to_string() } else { tf!("({loose_files} fichiers directement ici)", "({loose_files} files directly here)") }),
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
    let treemap = build_treemap(root, total, &items, &contents, &loose, &kinds);
    Analysis { kinds, old_big, root: root.to_path_buf(), items, total, stats: collector.stats, largest_files: largest, treemap }
}

/// « 4,2 Go · 35,0 % · Vidéos » : taille, part du total et type, pour l'infobulle d'un rectangle.
fn map_detail(size: u64, total: u64, kind: &str) -> String {
    let share = if total == 0 { 0.0 } else { size as f64 * 100.0 / total as f64 };
    tf!("{} · {} % · {kind}", "{} · {}% · {kind}", format_size(size), format!("{share:.1}").local_decimal())
}

/// Carte du contenu : un rectangle par élément du dossier (sous-dossier ou fichier), qui montre à l'intérieur
/// le contenu direct de chaque sous-dossier (les 10 plus gros, le reste regroupé) ; la couleur est le type de
/// fichier dominant. Au-delà de 30 éléments, les plus petits sont regroupés en un seul rectangle.
fn build_treemap(
    root: &Path,
    total: u64,
    items: &[Item],
    contents: &HashMap<PathBuf, Vec<Child>>,
    loose: &[(PathBuf, u64)],
    kinds: &[(&'static str, u64, u64)],
) -> Option<Treemap> {
    let mut groups: Vec<String> = kinds.iter().map(|k| k.0.to_string()).collect();
    if !groups.iter().any(|g| g == other_kind()) {
        groups.push(other_kind().into()); // couleur des éléments regroupés
    }
    let group_of = |kind: &str| groups.iter().position(|g| g == kind).unwrap_or(groups.len());
    let name_of = |path: &Path| path.file_name().map_or_else(|| path.display().to_string(), |n| n.to_string_lossy().into_owned());

    // Sous-dossiers (les lignes « fichiers directement ici » du tableau n'en font pas partie) et fichiers du dossier.
    let mut entries: Vec<(&Path, u64, bool)> = items.iter().filter(|i| i.is_dir).map(|i| (i.path.as_path(), i.size, true)).collect();
    entries.extend(loose.iter().map(|(path, size)| (path.as_path(), *size, false)));
    entries.retain(|e| e.1 > 0);
    entries.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));

    let mut nodes: Vec<TreemapNode> = Vec::new();
    for &(path, size, is_dir) in entries.iter().take(MAP_TOP) {
        let name = name_of(path);
        let list = contents.get(path).filter(|_| is_dir);
        let mut by_kind: HashMap<&'static str, u64> = HashMap::new();
        let mut children: Vec<TreemapNode> = Vec::new();
        if let Some(list) = list {
            for child in list {
                for (kind, bytes) in &child.kinds {
                    *by_kind.entry(kind).or_insert(0) += bytes;
                }
            }
            children = list
                .iter()
                .take(MAP_CHILDREN)
                .map(|child| TreemapNode {
                    label: child.name.clone(),
                    size: child.size,
                    group: group_of(child.dominant()),
                    detail: tf!("{} : {}", "{}: {}", child.name, map_detail(child.size, total, child.dominant())),
                    key: if child.is_dir { format!("dir:{}", path.join(&child.name).display()) } else { String::new() },
                    children: Vec::new(),
                })
                .collect();
            if list.len() > MAP_CHILDREN {
                let more = &list[MAP_CHILDREN..];
                let mut merged: HashMap<&'static str, u64> = HashMap::new();
                for child in more {
                    for (kind, bytes) in &child.kinds {
                        *merged.entry(kind).or_insert(0) += bytes;
                    }
                }
                let kind = dominant_kind(&merged);
                let label = tf!("Autres ({} éléments)", "Other ({} items)", more.len());
                let size = more.iter().map(|c| c.size).sum();
                children.push(TreemapNode { detail: tf!("{label} : {}", "{label}: {}", map_detail(size, total, kind)), label, size, group: group_of(kind), ..TreemapNode::default() });
            }
        } else {
            by_kind.insert(kind_of(path), size);
        }
        let kind = dominant_kind(&by_kind);
        nodes.push(TreemapNode {
            detail: tf!("{name} : {}", "{name}: {}", map_detail(size, total, kind)),
            label: name,
            size,
            group: group_of(kind),
            key: if is_dir { format!("dir:{}", path.display()) } else { String::new() },
            children,
        });
    }
    let hidden = &entries[entries.len().min(MAP_TOP)..];
    if !hidden.is_empty() {
        let size = hidden.iter().map(|e| e.1).sum();
        let label = tf!("Autres éléments ({})", "Other items ({})", hidden.len());
        nodes.push(TreemapNode { detail: tf!("{label} : {}", "{label}: {}", map_detail(size, total, other_kind())), label, size, group: group_of(other_kind()), ..TreemapNode::default() });
    }
    (!nodes.is_empty()).then(|| Treemap {
        caption: tf!("Carte de l'espace occupé dans {}", "Map of the space used in {}", root.display()),
        groups,
        action: "open".into(),
        nodes,
    })
}

/// Présente le contenu du dossier trié par taille (part du total, type), avec les plus gros fichiers.
fn report(analysis: &Analysis) -> Output {
    let mut selection = Selection::new(
        &tf!("Contenu de {}", "Contents of {}", analysis.root.display()),
        &[tr("Élément", "Item"), tr("Taille", "Size"), tr("Part", "Share"), tr("Type", "Type")],
    );
    selection.context = analysis.root.to_string_lossy().into_owned();
    selection.empty_message = tr("Ce dossier est vide.", "This folder is empty.").into();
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
                tf!("{share:.1} %", "{share:.1}%").local_decimal(),
                if item.is_dir { tr("Dossier", "Folder") } else { tr("Fichiers", "Files") }.into(),
            ],
            false,
        );
    }
    selection.actions = vec![
        ResultAction::new("open", tr("Ouvrir le dossier coché", "Open the ticked folder")).selecting(1, Some(1)),
        ResultAction::new("parent", tr("Dossier parent", "Parent folder")),
        ResultAction::new("refresh", tr("Actualiser", "Refresh")),
    ];
    let mut rows = vec![
        (tr("Dossier analysé", "Analysed folder").to_string(), analysis.root.display().to_string()),
        (tr("Taille totale", "Total size").to_string(), format_size(analysis.total)),
        (tr("Fichiers", "Files").to_string(), analysis.stats.files.to_string()),
        (tr("Dossiers", "Folders").to_string(), analysis.stats.folders.to_string()),
    ];
    if analysis.stats.unreadable > 0 {
        rows.push((tr("Éléments illisibles (droits)", "Unreadable items (permissions)").into(), analysis.stats.unreadable.to_string()));
    }
    let mut text = String::new();
    if analysis.stats.truncated {
        text.push_str(tr("Analyse interrompue (dossier énorme) : les tailles sont partielles.\n", "Analysis interrupted (huge folder): the sizes are partial.\n"));
    }
    if !analysis.largest_files.is_empty() {
        text.push_str(tr("Les plus gros fichiers :\n", "Largest files:\n"));
        for (path, size) in &analysis.largest_files {
            text.push_str(&format!("  {:>9}  {}\n", format_size(*size), path.display()));
        }
    }
    if analysis.total > 0 && !analysis.kinds.is_empty() {
        text.push_str(tr("Par type de fichier :\n", "By file type:\n"));
        for (kind, size, count) in &analysis.kinds {
            let share = *size as f64 * 100.0 / analysis.total as f64;
            text.push_str(&tf!("  {:<28} {:>9}  {:>5} %  ({count} fichier(s))\n", "  {:<28} {:>9}  {:>5}%  ({count} file(s))\n", kind, format_size(*size), format!("{share:.0}")));
        }
    }
    if !analysis.old_big.is_empty() {
        let total: u64 = analysis.old_big.iter().map(|f| f.1).sum();
        text.push_str(&tf!("Gros fichiers (plus de 100 Mo) non modifiés depuis plus d'un an, {} à récupérer peut-être :\n", "Large files (over 100 MB) not modified for over a year, {} possibly recoverable:\n", format_size(total)));
        for (path, size, days) in &analysis.old_big {
            text.push_str(&tf!("  {:>9}  {} j  {}\n", "  {:>9}  {} d  {}\n", format_size(*size), days, path.display()));
        }
    }
    let output = Output::table(rows);
    let output = match &analysis.treemap {
        Some(map) => output.with_treemap(map.clone()),
        None => output,
    };
    output.with_selection(selection).with_text(text.trim_end())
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

    fn walk_nodes<'a>(nodes: &'a [TreemapNode], out: &mut Vec<&'a TreemapNode>) {
        for node in nodes {
            out.push(node);
            walk_nodes(&node.children, out);
        }
    }

    #[test]
    fn the_map_shows_each_folder_with_its_content_inside() {
        let root = scratch("map");
        put(&root.join("grand/a.mp4"), &[0; 5000]);
        put(&root.join("grand/sous/b.png"), &[0; 2000]);
        put(&root.join("grand/sous/c.png"), &[0; 1000]);
        put(&root.join("petit/c.txt"), &[0; 100]);
        put(&root.join("vrac.txt"), &[0; 50]);
        let analysis = analyze(&root, &|_| {});
        let map = analysis.treemap.as_ref().unwrap();
        assert_eq!(map.groups, ["Vidéos", "Images", "Documents", "Autres"]);
        assert_eq!(map.action, "open");
        assert!(map.caption.contains(&root.display().to_string()));
        let labels: Vec<&str> = map.nodes.iter().map(|n| n.label.as_str()).collect();
        assert_eq!(labels, ["grand", "petit", "vrac.txt"]);
        let grand = &map.nodes[0];
        assert_eq!((grand.size, grand.group), (8000, 0), "type dominant : les vidéos");
        assert_eq!(grand.key, format!("dir:{}", root.join("grand").display()));
        let inner: Vec<(&str, u64, usize, bool)> = grand.children.iter().map(|c| (c.label.as_str(), c.size, c.group, c.key.is_empty())).collect();
        assert_eq!(inner, [("a.mp4", 5000, 0, true), ("sous", 3000, 1, false)]);
        assert_eq!(grand.children[1].key, format!("dir:{}", root.join("grand").join("sous").display()));
        assert_eq!(grand.detail, "grand : 7,8 Ko · 98,2 % · Vidéos");
        let loose = &map.nodes[2];
        assert!(loose.key.is_empty() && loose.children.is_empty());
        assert_eq!((loose.size, map.groups[loose.group].as_str()), (50, "Documents"));
        assert_eq!(loose.detail, "vrac.txt : 50 o · 0,6 % · Documents");
        // Les enfants ne dépassent jamais leur parent, et chaque rectangle a une infobulle.
        let mut all = Vec::new();
        walk_nodes(&map.nodes, &mut all);
        for node in &all {
            assert!(node.children.iter().map(|c| c.size).sum::<u64>() <= node.size, "{}", node.label);
            assert!(!node.detail.is_empty() && node.size > 0);
        }
        let output = report(&analysis);
        assert!(output.treemap.is_some() && output.selection.is_some());
    }

    #[test]
    fn the_map_groups_the_small_items_and_is_absent_for_an_empty_folder() {
        let root = scratch("map-caps");
        for n in 0..14 {
            put(&root.join(format!("gros/f{n:02}.bin")), &vec![0; 1000 - n * 10]);
        }
        for n in 0..33 {
            put(&root.join(format!("d{n:02}/x.bin")), &[0; 10]);
        }
        let map = analyze(&root, &|_| {}).treemap.unwrap();
        assert_eq!(map.nodes.len(), MAP_TOP + 1);
        let last = map.nodes.last().unwrap();
        assert_eq!(last.label, "Autres éléments (4)");
        assert!(last.key.is_empty() && last.children.is_empty() && last.size == 40);
        let gros = &map.nodes[0];
        assert_eq!(gros.label, "gros");
        assert_eq!(gros.children.len(), MAP_CHILDREN + 1);
        assert_eq!(gros.children.last().unwrap().label, "Autres (4 éléments)");
        // les rectangles sont triés du plus grand au plus petit
        assert!(map.nodes[..MAP_TOP].windows(2).all(|p| p[0].size >= p[1].size));

        let empty = scratch("map-empty");
        let analysis = analyze(&empty, &|_| {});
        assert!(analysis.treemap.is_none());
        assert!(report(&analysis).treemap.is_none());
        // un dossier qui ne contient que des fichiers vides n'a pas de carte non plus
        let zero = scratch("map-zero");
        put(&zero.join("vide.txt"), &[]);
        assert!(analyze(&zero, &|_| {}).treemap.is_none());
    }

    #[test]
    fn clicking_a_rectangle_runs_the_open_action_on_its_key() {
        let root = scratch("map-click");
        put(&root.join("a/b/c.bin"), &[0; 500]);
        let output = DiskUsage.run(&Input::new().with("folder", root.to_string_lossy().as_ref())).unwrap();
        let map = output.treemap.unwrap();
        let selection = output.selection.unwrap();
        assert!(selection.actions.iter().any(|a| a.id == map.action));
        // le rectangle de second niveau (a/b) ouvre directement ce sous-dossier
        let inner_key = map.nodes[0].children[0].key.clone();
        assert!(inner_key.ends_with("b"), "{inner_key}");
        let into = DiskUsage.result_action(&map.action, &[inner_key], &selection.context, &Input::new(), &|_| {}).unwrap();
        assert!(into.table[0].value.ends_with("b"));
        assert_eq!(into.selection.unwrap().rows.len(), 1);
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


    #[test]
    fn the_english_analysis_names_types_and_labels_in_english() {
        use multitool_core::i18n::{with_lang, Lang};
        with_lang(Lang::En, || {
            let root = scratch("usage-english");
            put(&root.join("big/a.mp4"), &[0; 5000]);
            put(&root.join("big/sub/b.png"), &[0; 2000]);
            // 101 octets de documents contre 100 d'« Autres » : sans cet écart, l'ordre des deux dépendrait du système de fichiers
            put(&root.join("small/c.txt"), &[0; 101]);
            put(&root.join("loose1.bin"), &[0; 50]);
            put(&root.join("loose2.bin"), &[0; 50]);
            let analysis = analyze(&root, &|_| {});
            let map = analysis.treemap.as_ref().unwrap();
            assert_eq!(map.groups, ["Videos", "Images", "Documents", "Other"]);
            assert!(map.caption.starts_with("Map of the space used in"), "{}", map.caption);
            let big = &map.nodes[0];
            assert_eq!(big.detail, "big: 6.8 KB · 97.2% · Videos");
            assert_eq!(big.children[0].detail, "a.mp4: 4.9 KB · 69.4% · Videos");
            let output = report(&analysis);
            let selection = output.selection.as_ref().unwrap();
            assert_eq!(selection.columns, ["Item", "Size", "Share", "Type"]);
            assert_eq!(selection.rows[0].cells[3], "Folder");
            assert!(selection.rows.iter().any(|r| r.cells[0] == "(2 files directly here)" && r.cells[3] == "Files"));
            assert_eq!(selection.actions.iter().map(|a| a.label.as_str()).collect::<Vec<_>>(), ["Open the ticked folder", "Parent folder", "Refresh"]);
            assert_eq!(output.table[1].label, "Total size");
            assert!(output.text.contains("By file type:") && output.text.contains("(1 file(s))"), "{}", output.text);
            assert!(output.text.contains("Videos") && !output.text.contains("Vidéos"));
            assert_eq!(kind_of(Path::new("a/film.MKV")), "Videos");
            assert_eq!(kind_of(Path::new("backup.zip")), "Archives and disc images");
            assert_eq!(kind_of(Path::new("music.flac")), "Music");
            assert_eq!(kind_of(Path::new("setup.exe")), "Programs");
            assert_eq!(kind_of(Path::new("main.rs")), "Code and logs");
            assert_eq!(kind_of(Path::new("no-extension")), "Other");
            let gone = DiskUsage.result_action("refresh", &[], "/nonexistent-folder", &Input::new(), &|_| {}).unwrap_err().to_string();
            assert!(gone.contains("no longer exists") || gone.contains("not found"), "{gone}");
        });
    }
}
