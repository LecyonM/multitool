//! « Effaceur sécurisé » : écrase le contenu d'un fichier (ou de tous les fichiers d'un dossier) avant de le supprimer, pour
//! qu'un logiciel de récupération ne retrouve pas son contenu. On voit TOUJOURS l'aperçu avant, et l'effacement demande une
//! confirmation : il est irréversible.
//!
//! Limite importante, rappelée dans l'interface : sur un SSD, une clé USB, un système de fichiers qui ne réécrit pas sur place
//! (Btrfs, ZFS, APFS, ReFS), un dossier synchronisé ou un volume avec instantanés, écraser un fichier ne garantit pas que les
//! anciennes données disparaissent. Seul le chiffrement du disque (ou l'effacement du support par le constructeur) le garantit.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Cursor, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use multitool_core::{
    format_size, Field, Input, Output, ProgressUpdate, ResultAction, Selection, Utility, UtilityError, UtilityInfo,
};
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::walk::{home_dir, is_link, split_for_display, walk_files, Limits};

pub struct SecureEraser;

/// Au-delà, l'aperçu serait inutilisable (et une erreur de saisie coûterait cher).
const MAX_FILES: usize = 5000;
/// Taille des blocs écrits : un million d'octets, pour ne pas charger un gros fichier en mémoire.
const CHUNK: usize = 1 << 20;

const LIMITS_TEXT: &str = "Irréversible. Sur un SSD, une clé USB, un système de fichiers qui ne réécrit pas sur place (Btrfs, ZFS, APFS, ReFS), un dossier synchronisé dans le nuage ou un volume avec instantanés, l'écrasement ne garantit pas la disparition des anciennes données : le contrôleur peut les avoir écrites ailleurs. Pour ces supports, chiffrez le disque ou utilisez l'effacement proposé par le constructeur. Les liens ne sont jamais suivis ni effacés.";

impl Utility for SecureEraser {
    fn info(&self) -> UtilityInfo {
        UtilityInfo::new(
            "secure_eraser",
            "Effaceur sécurisé de fichiers",
            "Écrase puis supprime un fichier ou tous les fichiers d'un dossier, pour qu'un logiciel de récupération ne retrouve pas leur contenu. Aperçu et confirmation avant tout effacement ; irréversible, et peu fiable sur un SSD.",
            "Fichiers",
        )
        .order(60)
    }

    fn fields(&self) -> Vec<Field> {
        vec![
            Field::file("file", "Fichier à effacer").optional(),
            Field::folder("folder", "ou dossier à effacer (tous ses fichiers)").optional(),
            Field::select(
                "passes",
                "Écrasement",
                &[
                    ("1", "1 passage de données aléatoires"),
                    ("3", "3 passages : aléatoire, aléatoire, zéros"),
                    ("7", "7 passages : six aléatoires puis zéros (très lent)"),
                ],
            )
            .default_value(json!("3")),
            Field::checkbox("remove_folders", "Supprimer aussi les dossiers devenus vides (cas d'un dossier)").default_value(json!(true)),
        ]
    }

    fn run(&self, input: &Input) -> Result<Output, UtilityError> {
        let (file, folder) = (input.string("file"), input.string("folder"));
        let clean = |s: &str| s.trim().trim_matches('"').to_string();
        let (file, folder) = (clean(&file), clean(&folder));
        let (path, is_folder) = match (file.is_empty(), folder.is_empty()) {
            (true, true) => return Err(UtilityError::InvalidInput("Choisissez un fichier ou un dossier à effacer.".into())),
            (false, false) => return Err(UtilityError::InvalidInput("Choisissez un fichier OU un dossier, pas les deux à la fois.".into())),
            (false, true) => (PathBuf::from(file), false),
            (true, false) => (PathBuf::from(folder), true),
        };
        let root = guard(&path, is_folder).map_err(UtilityError::InvalidInput)?;
        let passes = parse_passes(&input.string("passes"));
        let files = list(&root, is_folder)?;
        Ok(preview(&root, is_folder, passes, input.bool("remove_folders"), &files))
    }

    fn result_action(
        &self,
        action: &str,
        keys: &[String],
        context: &str,
        _input: &Input,
        progress: &dyn Fn(ProgressUpdate),
    ) -> Result<Output, UtilityError> {
        if action != "erase" {
            return Err(UtilityError::NotFound(format!("action « {action} »")));
        }
        if keys.is_empty() {
            return Err(UtilityError::InvalidInput("Cochez au moins un fichier à effacer.".into()));
        }
        let context: Context = serde_json::from_str(context).map_err(|_| UtilityError::Failed("Le contexte est perdu : relancez l'aperçu.".into()))?;
        // Les garde-fous sont revérifiés au moment du clic.
        guard(Path::new(&context.root), context.is_folder).map_err(UtilityError::InvalidInput)?;
        Ok(erase_all(&context, keys, progress))
    }
}

/// Ce que le clic doit savoir de l'aperçu.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Context {
    root: String,
    is_folder: bool,
    passes: u32,
    remove_folders: bool,
}

/// Nombre de passages choisi dans la liste (3 par défaut si la valeur est inconnue).
fn parse_passes(text: &str) -> u32 {
    match text {
        "1" => 1,
        "7" => 7,
        _ => 3,
    }
}

/// Refuse ce qu'on ne doit jamais effacer d'un coup : un chemin inexistant, un lien, la racine d'un disque, le dossier personnel
/// (ou un dossier qui le contient) et les dossiers du système. Renvoie le chemin canonique.
fn guard(path: &Path, is_folder: bool) -> Result<PathBuf, String> {
    let meta = fs::symlink_metadata(path).map_err(|_| "Ce chemin n'existe pas.".to_string())?;
    if is_link(&meta) {
        return Err("Ce chemin est un lien : choisissez le fichier ou le dossier réel, les liens ne sont jamais suivis.".into());
    }
    if is_folder != meta.is_dir() {
        return Err(if is_folder { "Ce n'est pas un dossier.".into() } else { "Ce n'est pas un fichier ordinaire.".into() });
    }
    let canonical = fs::canonicalize(path).map_err(|e| format!("Chemin illisible : {e}"))?;
    if is_folder {
        // Le chemin tel que donné ET le chemin réel : sous macOS, « /etc » mène en réalité à « /private/etc ».
        if too_general(path) || too_general(&canonical) {
            return Err("Ce dossier est trop général ou appartient au système : choisissez un dossier précis, plus bas dans l'arborescence.".into());
        }
        let home = home_dir().and_then(|h| fs::canonicalize(h).ok());
        if home.is_some_and(|home| home.starts_with(&canonical)) {
            return Err("Ce dossier est votre dossier personnel (ou en contient un) : choisissez un sous-dossier précis.".into());
        }
    }
    Ok(canonical)
}

/// Racine d'un disque, dossier de premier niveau (« /home », « C:\\Users ») ou dossier système directement sous la racine
/// (« /usr/lib », « C:\\Windows\\System32 ») : trop général pour un effacement d'un seul clic.
fn too_general(path: &Path) -> bool {
    const SYSTEM: [&str; 19] = [
        "windows", "program files", "program files (x86)", "programdata", "bin", "boot", "dev", "etc", "lib", "lib64", "proc", "root", "run", "sbin", "sys", "usr", "var", "system", "library",
    ];
    let names: Vec<String> = path
        .components()
        .filter_map(|c| match c {
            std::path::Component::Normal(name) => Some(name.to_string_lossy().to_lowercase()),
            _ => None,
        })
        .collect();
    names.len() < 2 || (names.len() == 2 && SYSTEM.contains(&names[0].as_str()))
}

/// Fichiers à effacer, triés ; liens ignorés.
fn list(root: &Path, is_folder: bool) -> Result<Vec<(PathBuf, u64)>, UtilityError> {
    let mut files: Vec<(PathBuf, u64)> = Vec::new();
    if is_folder {
        walk_files(root, &Limits::default(), |path, size, _| files.push((path.to_path_buf(), size)), |_| {});
    } else {
        let size = fs::metadata(root).map(|m| m.len()).unwrap_or(0);
        files.push((root.to_path_buf(), size));
    }
    files.sort();
    if files.len() > MAX_FILES {
        return Err(UtilityError::InvalidInput(format!(
            "{} fichiers : trop pour un aperçu fiable (limite {MAX_FILES}). Effacez un sous-dossier à la fois.",
            files.len()
        )));
    }
    Ok(files)
}

/// Aperçu : un récapitulatif et le tableau des fichiers (tous cochés) avec le bouton rouge d'effacement.
fn preview(root: &Path, is_folder: bool, passes: u32, remove_folders: bool, files: &[(PathBuf, u64)]) -> Output {
    let total: u64 = files.iter().map(|(_, size)| size).sum();
    let mut selection = Selection::new(&format!("Fichiers qui seront effacés dans {}", root.display()), &["Fichier", "Taille", "Dossier"]);
    selection.empty_message = "Ce dossier ne contient aucun fichier.".into();
    for (path, size) in files {
        let (name, folder) = split_for_display(path);
        selection.push(path.to_string_lossy().into_owned(), vec![name, format_size(*size), folder], true);
    }
    selection.context = serde_json::to_string(&Context { root: root.to_string_lossy().into_owned(), is_folder, passes, remove_folders }).unwrap_or_default();
    selection.actions = vec![ResultAction::new("erase", "Effacer définitivement les fichiers cochés")
        .danger()
        .selecting(1, None)
        .confirm("Effacer définitivement {n} fichier(s) ? C'est irréversible : le contenu sera écrasé puis le fichier supprimé, sans corbeille.")];
    Output::table(vec![
        ("Cible", root.display().to_string()),
        ("Fichiers", files.len().to_string()),
        ("Volume à écraser", format!("{} × {} passage(s) = {}", format_size(total), passes, format_size(total.saturating_mul(u64::from(passes))))),
    ])
    .with_selection(selection)
    .with_text(format!("Rien n'est effacé avant le clic sur le bouton rouge. {LIMITS_TEXT}"))
}

/// Écriture sur place avec synchronisation entre les passages (sans elle, le système peut ne jamais écrire que le dernier).
trait Sink: Write + Seek {
    /// Force l'écriture sur le support (sans elle, le système pourrait ne jamais écrire que le dernier passage).
    fn sync(&mut self) -> io::Result<()>;
}

impl Sink for File {
    fn sync(&mut self) -> io::Result<()> {
        self.sync_all()
    }
}

impl Sink for Cursor<Vec<u8>> {
    fn sync(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Écrase `len` octets depuis le début, `passes` fois : des octets aléatoires, puis des zéros au dernier passage s'il y en a
/// plusieurs. `tick` reçoit le nombre d'octets écrits à chaque bloc.
fn overwrite<S: Sink>(out: &mut S, len: u64, passes: u32, mut tick: impl FnMut(u64)) -> io::Result<()> {
    let mut buffer = vec![0u8; CHUNK.min(usize::try_from(len).unwrap_or(CHUNK)).max(1)];
    for pass in 0..passes {
        out.seek(SeekFrom::Start(0))?;
        let zeros = passes > 1 && pass == passes - 1;
        let mut left = len;
        while left > 0 {
            let n = left.min(buffer.len() as u64) as usize;
            if zeros {
                buffer[..n].fill(0);
            } else {
                getrandom::fill(&mut buffer[..n]).map_err(|e| io::Error::other(e.to_string()))?;
            }
            out.write_all(&buffer[..n])?;
            left -= n as u64;
            tick(n as u64);
        }
        out.flush()?;
        out.sync()?;
    }
    Ok(())
}

/// Efface un fichier : écrasement, troncature, nom brouillé, suppression. Renvoie la taille écrasée.
fn erase_one(path: &Path, passes: u32, tick: impl FnMut(u64)) -> Result<u64, String> {
    let meta = fs::symlink_metadata(path).map_err(|_| "n'existe plus".to_string())?;
    if !meta.is_file() || is_link(&meta) {
        return Err("n'est plus un fichier ordinaire".into());
    }
    let len = meta.len();
    let mut permissions = meta.permissions();
    if permissions.readonly() {
        // Un fichier en lecture seule ne peut pas être ouvert en écriture : l'utilisateur a demandé l'effacement, on lève la protection.
        #[allow(clippy::permissions_set_readonly_false)]
        permissions.set_readonly(false);
        fs::set_permissions(path, permissions).map_err(|e| format!("protection en écriture impossible à lever ({e})"))?;
    }
    if len > 0 {
        let mut file = OpenOptions::new().write(true).open(path).map_err(|e| format!("ouverture impossible ({}), le fichier est peut-être utilisé", e.kind()))?;
        overwrite(&mut file, len, passes, tick).map_err(|e| format!("écrasement interrompu ({e})"))?;
        file.set_len(0).map_err(|e| format!("troncature impossible ({e})"))?;
        file.sync_all().map_err(|e| format!("synchronisation impossible ({e})"))?;
    }
    // Le nom d'origine peut être révélateur : on le brouille avant de supprimer (sans importance si cela échoue).
    let mut random = [0u8; 8];
    let target = match getrandom::fill(&mut random) {
        Ok(()) => path.with_file_name(random.iter().map(|b| format!("{b:02x}")).collect::<String>()),
        Err(_) => path.to_path_buf(),
    };
    let final_path = if fs::symlink_metadata(&target).is_err() && fs::rename(path, &target).is_ok() { target } else { path.to_path_buf() };
    fs::remove_file(&final_path).map_err(|e| format!("suppression impossible ({e})"))?;
    Ok(len)
}

/// Efface les fichiers cochés, un à un, en suivant l'avancement ; puis supprime les dossiers devenus vides si demandé.
fn erase_all(context: &Context, keys: &[String], progress: &dyn Fn(ProgressUpdate)) -> Output {
    let root = Path::new(&context.root);
    let sizes: Vec<u64> = keys.iter().map(|k| fs::symlink_metadata(k).map_or(0, |m| m.len())).collect();
    let work: u64 = sizes.iter().sum::<u64>().saturating_mul(u64::from(context.passes)).max(1);
    let done = std::cell::Cell::new(0u64);
    let mut grid = multitool_core::Grid::new(&["Résultat", "Fichier", "Taille"]);
    let (mut erased, mut skipped, mut bytes) = (0u64, 0u64, 0u64);
    for (index, key) in keys.iter().enumerate() {
        let path = Path::new(key);
        let name = split_for_display(path).0;
        let verdict = if !path.starts_with(root) {
            Err("n'est pas dans le dossier choisi".to_string())
        } else {
            erase_one(path, context.passes, |n| {
                done.set(done.get() + n);
                progress(ProgressUpdate::new(done.get() as f64 / work as f64, format!("Effacement : fichier {} sur {} ({name})", index + 1, keys.len())));
            })
        };
        match verdict {
            Ok(size) => {
                erased += 1;
                bytes += size;
                grid.push(vec!["Effacé".into(), name, format_size(size)]);
            }
            Err(reason) => {
                skipped += 1;
                grid.push(vec![format!("Ignoré : {reason}"), name, format_size(sizes[index])]);
            }
        }
    }
    let removed = if context.is_folder && context.remove_folders { remove_empty_folders(root) } else { 0 };
    Output::table(vec![
        ("Fichiers effacés", erased.to_string()),
        ("Ignorés", skipped.to_string()),
        ("Données écrasées", format_size(bytes)),
        ("Dossiers vides supprimés", removed.to_string()),
    ])
    .with_grid(grid)
    .with_text(LIMITS_TEXT)
}

/// Supprime les dossiers vides sous `root`, du plus profond au plus haut, puis `root` lui-même s'il est vide.
/// `remove_dir` refuse tout dossier qui contient encore quelque chose.
fn remove_empty_folders(root: &Path) -> u64 {
    let mut folders = vec![root.to_path_buf()];
    let mut index = 0;
    while index < folders.len() {
        if let Ok(entries) = fs::read_dir(&folders[index]) {
            for entry in entries.flatten() {
                if fs::symlink_metadata(entry.path()).is_ok_and(|m| m.is_dir() && !is_link(&m)) {
                    folders.push(entry.path());
                }
            }
        }
        index += 1;
    }
    folders.sort_by_key(|f| std::cmp::Reverse(f.as_os_str().len()));
    folders.iter().filter(|f| fs::remove_dir(f).is_ok()).count() as u64
}

#[cfg(test)]
mod tests {
    use super::super::walk::testing::{put, scratch};
    use super::*;
    use std::cell::RefCell;

    fn erase(context: &Context, keys: &[PathBuf]) -> Output {
        let keys: Vec<String> = keys.iter().map(|k| k.to_string_lossy().into_owned()).collect();
        erase_all(context, &keys, &|_| {})
    }

    fn context(root: &Path, is_folder: bool, remove_folders: bool) -> Context {
        Context { root: root.to_string_lossy().into_owned(), is_folder, passes: 1, remove_folders }
    }

    #[test]
    fn overwrite_replaces_every_byte_and_ends_with_zeros() {
        let original: Vec<u8> = (0..3_000_000u32).map(|i| (i % 251) as u8 | 1).collect();
        let reached = RefCell::new(0u64);
        for passes in [1u32, 3, 7] {
            let mut cursor = Cursor::new(original.clone());
            overwrite(&mut cursor, original.len() as u64, passes, |n| *reached.borrow_mut() += n).unwrap();
            let after = cursor.into_inner();
            assert_eq!(after.len(), original.len(), "la taille ne change pas");
            if passes == 1 {
                let same = after.iter().zip(&original).filter(|(a, b)| a == b).count();
                assert!(same < original.len() / 100, "le contenu doit être remplacé par des octets aléatoires ({same} octets identiques)");
                assert!(after.iter().any(|&b| b != 0), "un seul passage est aléatoire, pas nul");
            } else {
                assert!(after.iter().all(|&b| b == 0), "le dernier passage écrit des zéros ({passes} passages)");
            }
        }
        assert_eq!(*reached.borrow(), 3_000_000 * (1 + 3 + 7), "chaque octet est compté à chaque passage");
        let mut empty = Cursor::new(Vec::new());
        overwrite(&mut empty, 0, 3, |_| panic!("rien à écrire")).unwrap();
    }

    #[test]
    fn a_real_file_is_overwritten_in_place_then_removed() {
        let root = scratch("erase-file");
        let path = root.join("secret.txt");
        put(&path, &vec![b'S'; 2_500_000]);
        // Un second nom sur le même contenu prouve que l'écrasement se fait sur place (même fichier), pas par simple suppression.
        let twin = root.join("jumeau.txt");
        fs::hard_link(&path, &twin).unwrap();
        let mut file = OpenOptions::new().write(true).open(&path).unwrap();
        overwrite(&mut file, 2_500_000, 1, |_| {}).unwrap();
        drop(file);
        let content = fs::read(&twin).unwrap();
        assert_eq!(content.len(), 2_500_000);
        assert!(content.iter().filter(|&&b| b == b'S').count() < 25_000, "le contenu d'origine n'est plus lisible par l'autre nom");
        assert_eq!(erase_one(&path, 3, |_| {}).unwrap(), 2_500_000);
        assert!(!path.exists());
        assert_eq!(fs::metadata(&twin).unwrap().len(), 0, "le fichier est tronqué après l'écrasement");
        assert_eq!(fs::read_dir(&root).unwrap().count(), 1, "aucun fichier au nom brouillé ne reste");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn read_only_and_empty_files_are_erased_too() {
        let root = scratch("erase-readonly");
        let locked = root.join("verrou.txt");
        put(&locked, b"contenu protege");
        let mut permissions = fs::metadata(&locked).unwrap().permissions();
        permissions.set_readonly(true);
        fs::set_permissions(&locked, permissions).unwrap();
        assert_eq!(erase_one(&locked, 1, |_| {}).unwrap(), 15);
        assert!(!locked.exists());
        let empty = root.join("vide.txt");
        put(&empty, b"");
        assert_eq!(erase_one(&empty, 3, |_| {}).unwrap(), 0);
        assert!(!empty.exists());
        assert!(erase_one(&root.join("absent.txt"), 1, |_| {}).unwrap_err().contains("n'existe plus"));
        assert!(erase_one(&root, 1, |_| {}).unwrap_err().contains("plus un fichier"));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_folder_is_previewed_then_only_checked_files_are_erased() {
        let root = scratch("erase-folder");
        put(&root.join("a.txt"), b"aaa");
        put(&root.join("sous").join("b.txt"), b"bbbb");
        put(&root.join("sous").join("profond").join("c.txt"), b"c");
        put(&root.join("garde.txt"), b"a garder");
        let canonical = fs::canonicalize(&root).unwrap();
        let files = list(&canonical, true).unwrap();
        assert_eq!(files.len(), 4);
        let output = preview(&canonical, true, 3, true, &files);
        assert_eq!(output.table[1].value, "4");
        assert!(output.table[2].value.contains("× 3 passage(s)"), "{}", output.table[2].value);
        let selection = output.selection.unwrap();
        assert!(selection.rows.iter().all(|r| r.checked), "tout est coché, l'utilisateur décoche ce qu'il garde");
        let action = &selection.actions[0];
        assert!(action.danger && action.confirm.is_some() && action.id == "erase");
        assert!(output.text.contains("SSD"), "la limite sur les SSD est affichée");

        let context: Context = serde_json::from_str(&selection.context).unwrap();
        let to_erase: Vec<PathBuf> = ["a.txt", "sous/b.txt", "sous/profond/c.txt"].iter().map(|p| canonical.join(p)).collect();
        let result = erase(&Context { passes: 1, ..context }, &to_erase);
        assert_eq!((result.table[0].value.as_str(), result.table[1].value.as_str()), ("3", "0"));
        assert_eq!(result.table[3].value, "2", "sous/profond et sous sont vides et supprimés");
        assert!(!root.join("a.txt").exists() && !root.join("sous").exists());
        assert_eq!(fs::read(root.join("garde.txt")).unwrap(), b"a garder", "le fichier décoché est intact");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn the_folder_itself_goes_when_everything_is_erased() {
        let base = scratch("erase-whole");
        let root = base.join("a_effacer");
        put(&root.join("x.txt"), b"x");
        put(&root.join("y").join("z.txt"), b"z");
        let canonical = fs::canonicalize(&root).unwrap();
        let keys = [canonical.join("x.txt"), canonical.join("y/z.txt")];
        let kept = erase(&context(&canonical, true, false), &keys);
        assert_eq!(kept.table[3].value, "0");
        assert!(root.join("y").is_dir(), "sans l'option, les dossiers restent");
        let again = remove_empty_folders(&canonical);
        assert_eq!(again, 2);
        assert!(!root.exists());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn changes_after_the_preview_and_foreign_keys_are_refused() {
        let root = scratch("erase-stale");
        put(&root.join("a.txt"), b"a");
        put(&root.join("b.txt"), b"b");
        let canonical = fs::canonicalize(&root).unwrap();
        fs::remove_file(canonical.join("a.txt")).unwrap();
        fs::create_dir(canonical.join("a.txt")).unwrap();
        let outside = scratch("erase-outside");
        put(&outside.join("autre.txt"), b"hors dossier");
        let result = erase(&context(&canonical, true, false), &[canonical.join("a.txt"), canonical.join("b.txt"), outside.join("autre.txt"), canonical.join("absent.txt")]);
        assert_eq!((result.table[0].value.as_str(), result.table[1].value.as_str()), ("1", "3"));
        assert!(canonical.join("a.txt").is_dir());
        assert_eq!(fs::read(outside.join("autre.txt")).unwrap(), b"hors dossier", "un chemin hors du dossier choisi n'est jamais touché");
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&outside);
    }

    #[test]
    fn dangerous_targets_are_refused() {
        let root = scratch("erase-guard");
        put(&root.join("f.txt"), b"x");
        assert!(guard(&root.join("absent"), true).unwrap_err().contains("n'existe pas"));
        assert!(guard(&root.join("f.txt"), true).unwrap_err().contains("pas un dossier"));
        assert!(guard(&root, false).unwrap_err().contains("pas un fichier"));
        assert!(guard(&root.join("f.txt"), false).is_ok());
        assert!(guard(&root, true).is_ok(), "un dossier précis est accepté");
        let disk_root = if cfg!(windows) { "C:\\" } else { "/" };
        assert!(guard(Path::new(disk_root), true).unwrap_err().contains("trop général"));
        #[cfg(unix)]
        {
            for system in ["/etc", "/usr", "/usr/lib", "/var"] {
                if Path::new(system).is_dir() {
                    assert!(guard(Path::new(system), true).is_err(), "{system}");
                }
            }
            std::os::unix::fs::symlink(root.join("f.txt"), root.join("lien")).unwrap();
            assert!(guard(&root.join("lien"), false).unwrap_err().contains("lien"));
            if let Some(home) = home_dir() {
                assert!(guard(&home, true).is_err(), "le dossier personnel est refusé");
                if let Some(parent) = home.parent() {
                    assert!(guard(parent, true).is_err(), "un dossier qui contient le dossier personnel aussi");
                }
            }
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn input_and_actions_are_checked() {
        let root = scratch("erase-input");
        put(&root.join("f.txt"), b"contenu");
        let tool = SecureEraser;
        let file = root.join("f.txt").to_string_lossy().into_owned();
        let folder = root.to_string_lossy().into_owned();
        assert!(tool.run(&Input::new()).unwrap_err().to_string().contains("Choisissez un fichier ou un dossier"));
        assert!(tool.run(&Input::new().with("file", file.as_str()).with("folder", folder.as_str())).unwrap_err().to_string().contains("OU"));
        let ok = tool.run(&Input::new().with("file", file.as_str()).with("passes", "7")).unwrap();
        let selection = ok.selection.unwrap();
        assert_eq!(selection.rows.len(), 1);
        let context: Context = serde_json::from_str(&selection.context).unwrap();
        assert_eq!((context.passes, context.is_folder), (7, false));
        assert_eq!(parse_passes("1"), 1);
        assert_eq!(parse_passes("n'importe quoi"), 3);
        let call = |action: &str, keys: &[String], ctx: &str| tool.result_action(action, keys, ctx, &Input::new(), &|_| {});
        assert!(call("erase", &[], &selection.context).is_err(), "rien de coché");
        assert!(call("erase", &["x".into()], "pas du json").is_err());
        assert!(call("autre", &["x".into()], &selection.context).is_err());
        let done = call("erase", &selection.rows.iter().map(|r| r.key.clone()).collect::<Vec<_>>(), &selection.context).unwrap();
        assert_eq!(done.table[0].value, "1");
        assert!(!root.join("f.txt").exists());
        let _ = fs::remove_dir_all(&root);
    }
}
