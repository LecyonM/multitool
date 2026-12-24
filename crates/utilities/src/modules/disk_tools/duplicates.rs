//! « Détecteur de doublons » : fichiers strictement identiques dans un dossier, avec suppression au
//! choix. Deux fichiers sont des doublons s'ils ont la même taille **et** la même empreinte SHA-256.
//!
//! Garde-fou : au moment de supprimer, chaque fichier coché doit encore avoir au moins un jumeau
//! identique présent (revérifié par empreinte) ; on ne peut donc jamais supprimer toutes les
//! copies d'un même fichier, même en cochant tout.

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use multitool_core::{
    format_size, Field, Grid, Input, Output, ProgressUpdate, ResultAction, Selection, Utility,
    UtilityError, UtilityInfo,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};

use super::walk::{home_dir, is_link, split_for_display, walk_files, Limits};

pub struct Duplicates;

const PARTIAL: usize = 64 * 1024;
/// Plafond d'affichage : au-delà, la liste serait inutilisable.
const MAX_GROUPS: usize = 2000;

impl Utility for Duplicates {
    fn info(&self) -> UtilityInfo {
        UtilityInfo::new(
            "duplicates",
            "Détecteur de doublons",
            "Trouve les fichiers strictement identiques dans un dossier et vous laisse supprimer les copies en trop.",
            "Fichiers",
        ).order(20)
    }

    fn fields(&self) -> Vec<Field> {
        let mut folder = Field::folder("folder", "Dossier à analyser");
        if let Some(home) = home_dir() {
            folder = folder.default_value(json!(home.join("Documents").to_string_lossy()));
        }
        vec![
            folder,
            Field::number("min_kb", "Ignorer les fichiers de moins de (Ko)")
                .range(0.0, 10_000_000.0)
                .default_value(json!(100)),
        ]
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
        if text.trim().is_empty() {
            return Err(UtilityError::InvalidInput("Choisissez le dossier à analyser.".into()));
        }
        let root = PathBuf::from(text.trim().trim_matches('"'));
        if !root.is_dir() {
            return Err(UtilityError::InvalidInput("Dossier introuvable : vérifiez le chemin.".into()));
        }
        let min = (input.number("min_kb").unwrap_or(100.0).max(0.0) * 1024.0) as u64;
        let found = find(&root, min, progress);
        Ok(found.into_output(&root))
    }

    fn result_action(
        &self,
        action: &str,
        keys: &[String],
        context: &str,
        _input: &Input,
        progress: &dyn Fn(ProgressUpdate),
    ) -> Result<Output, UtilityError> {
        if action != "delete" {
            return Err(UtilityError::NotFound(format!("action « {action} »")));
        }
        if keys.is_empty() {
            return Err(UtilityError::InvalidInput("Cochez au moins un fichier à supprimer.".into()));
        }
        let groups: Vec<Group> = serde_json::from_str(context)
            .map_err(|_| UtilityError::Failed("Le contexte est perdu : relancez l'analyse.".into()))?;
        Ok(delete(&groups, keys, progress))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Group {
    pub size: u64,
    pub sha256: String,
    pub files: Vec<String>,
}

pub struct Found {
    pub groups: Vec<Group>,
    pub scanned: u64,
    pub truncated: bool,
}

/// Empreinte SHA-256 d'un fichier, ou seulement de ses premiers octets si une limite est donnée ; `None` si la lecture échoue.
fn hash_file(path: &Path, limit: Option<usize>) -> Option<String> {
    let mut file = File::open(path).ok()?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 256 * 1024];
    let mut left = limit.unwrap_or(usize::MAX);
    while left > 0 {
        let want = buffer.len().min(left);
        let read = file.read(&mut buffer[..want]).ok()?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
        left -= read;
    }
    Some(hasher.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

/// Cherche les doublons : regroupe par taille, compare l'empreinte du début puis du fichier entier, et classe les groupes qui font gagner le plus de place d'abord.
pub fn find(root: &Path, min_size: u64, progress: &dyn Fn(ProgressUpdate)) -> Found {
    // 1. Regroupement par taille.
    let mut by_size: HashMap<u64, Vec<PathBuf>> = HashMap::new();
    let mut scanned = 0u64;
    let stats = walk_files(
        root,
        &Limits::default(),
        |path, size, _| {
            if size > 0 && size >= min_size {
                by_size.entry(size).or_default().push(path.to_path_buf());
            }
        },
        |s| progress(ProgressUpdate::indeterminate(format!("Parcours : {} fichiers vus", s.files))),
    );
    scanned += stats.files;
    let candidates: Vec<(u64, Vec<PathBuf>)> = by_size.into_iter().filter(|(_, files)| files.len() > 1).collect();
    let total: usize = candidates.iter().map(|(_, files)| files.len()).sum();

    // 2. Empreinte du début, puis du fichier entier pour ceux qui se ressemblent.
    let mut groups: Vec<Group> = Vec::new();
    let mut done = 0usize;
    for (size, files) in candidates {
        let mut partial: HashMap<String, Vec<PathBuf>> = HashMap::new();
        for path in files {
            done += 1;
            progress(ProgressUpdate::new(
                done as f64 / total.max(1) as f64,
                format!("Comparaison : {done} fichiers sur {total}"),
            ));
            if let Some(hash) = hash_file(&path, Some(PARTIAL)) {
                partial.entry(hash).or_default().push(path);
            }
        }
        for (_, same_start) in partial.into_iter().filter(|(_, v)| v.len() > 1) {
            let mut full: HashMap<String, Vec<PathBuf>> = HashMap::new();
            for path in same_start {
                if let Some(hash) = hash_file(&path, None) {
                    full.entry(hash).or_default().push(path);
                }
            }
            for (sha256, mut files) in full.into_iter().filter(|(_, v)| v.len() > 1) {
                files.sort();
                groups.push(Group { size, sha256, files: files.iter().map(|p| p.display().to_string()).collect() });
            }
        }
    }
    // Les groupes qui font gagner le plus de place d'abord.
    groups.sort_by(|a, b| {
        let waste = |g: &Group| g.size * (g.files.len() as u64 - 1);
        waste(b).cmp(&waste(a)).then_with(|| a.files[0].cmp(&b.files[0]))
    });
    let truncated = groups.len() > MAX_GROUPS || stats.truncated;
    groups.truncate(MAX_GROUPS);
    Found { groups, scanned, truncated }
}

/// Date de dernière modification d'un fichier, si on peut la lire.
fn modified(path: &str) -> Option<SystemTime> {
    fs::metadata(path).and_then(|m| m.modified()).ok()
}

/// Date au format JJ/MM/AAAA (UTC) d'une date de modification ; vide si elle est inconnue.
pub(super) fn date_of(time: Option<SystemTime>) -> String {
    let Some(time) = time else { return String::new() };
    let seconds = time.duration_since(SystemTime::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let z = (seconds / 86_400) as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{day:02}/{month:02}/{year}")
}

impl Found {
    /// Présente les groupes de doublons dans un tableau à cocher, avec la place qui serait récupérée.
    fn into_output(self, root: &Path) -> Output {
        let wasted: u64 = self.groups.iter().map(|g| g.size * (g.files.len() as u64 - 1)).sum();
        let mut selection = Selection::new(
            &format!("Doublons trouvés dans {}", root.display()),
            &["Groupe", "Fichier", "Dossier", "Taille", "Modifié le"],
        );
        selection.empty_message = "Aucun doublon : tous les fichiers sont différents.".into();
        for (index, group) in self.groups.iter().enumerate() {
            // On garde par défaut le plus ancien : c'est le plus probablement l'original.
            let keep = group
                .files
                .iter()
                .min_by_key(|f| (modified(f).unwrap_or(SystemTime::now()), f.len()))
                .cloned();
            for file in &group.files {
                let (name, folder) = split_for_display(Path::new(file));
                selection.push(
                    file.clone(),
                    vec![format!("{}", index + 1), name, folder, format_size(group.size), date_of(modified(file))],
                    Some(file) != keep.as_ref(),
                );
            }
        }
        selection.context = serde_json::to_string(&self.groups).unwrap_or_default();
        selection.actions = vec![ResultAction::new("delete", "Supprimer définitivement les fichiers cochés")
            .danger()
            .selecting(1, None)
            .confirm("Supprimer définitivement {n} fichier(s) ? Ils ne passent pas par la corbeille. Au moins une copie de chaque groupe est toujours conservée.")];
        let mut text = String::from("Dans chaque groupe, le fichier le plus ancien est conservé (décoché) et les autres sont cochés : vérifiez avant de supprimer. Un fichier n'est jamais supprimé s'il n'en reste pas une copie identique.");
        if self.truncated {
            text.push_str("\nLa liste est limitée aux 2000 groupes les plus lourds (ou l'analyse a été interrompue).");
        }
        Output::table(vec![
            ("Fichiers examinés", self.scanned.to_string()),
            ("Groupes de doublons", self.groups.len().to_string()),
            ("Espace récupérable", format_size(wasted)),
        ])
        .with_selection(selection)
        .with_text(text)
    }
}

/// Supprime les fichiers cochés, après avoir revérifié pour chacun qu'il reste au moins un exemplaire identique ; renvoie le compte rendu.
fn delete(groups: &[Group], keys: &[String], progress: &dyn Fn(ProgressUpdate)) -> Output {
    let mut grid = Grid::new(&["Résultat", "Fichier"]);
    let (mut deleted, mut freed, mut refused) = (0u64, 0u64, 0u64);
    for (index, key) in keys.iter().enumerate() {
        progress(ProgressUpdate::new(index as f64 / keys.len() as f64, format!("Vérification et suppression : {} sur {}", index + 1, keys.len())));
        let verdict = (|| -> Result<u64, String> {
            let group = groups
                .iter()
                .find(|g| g.files.contains(key))
                .ok_or("ne fait partie d'aucun groupe trouvé")?;
            let meta = fs::symlink_metadata(key).map_err(|_| "n'existe plus")?;
            if !meta.is_file() || is_link(&meta) {
                return Err("n'est plus un fichier ordinaire".into());
            }
            if hash_file(Path::new(key), None).as_deref() != Some(group.sha256.as_str()) {
                return Err("a été modifié depuis l'analyse".into());
            }
            // Un jumeau encore présent et vraiment identique doit rester (ceux déjà supprimés ne comptent plus) :
            // si tout est coché, la dernière copie est donc épargnée.
            let survivor = group.files.iter().filter(|f| *f != key).any(|f| {
                fs::symlink_metadata(f).is_ok_and(|m| m.is_file() && !is_link(&m))
                    && hash_file(Path::new(f), None).as_deref() == Some(group.sha256.as_str())
            });
            if !survivor {
                return Err("dernière copie conservée par sécurité".into());
            }
            fs::remove_file(key).map_err(|e| e.to_string())?;
            Ok(group.size)
        })();
        match verdict {
            Ok(size) => {
                deleted += 1;
                freed += size;
                grid.push(vec!["Supprimé".into(), key.clone()]);
            }
            Err(reason) => {
                refused += 1;
                grid.push(vec![format!("Conservé : {reason}"), key.clone()]);
            }
        }
    }
    Output::table(vec![
        ("Supprimés", deleted.to_string()),
        ("Conservés", refused.to_string()),
        ("Espace libéré", format_size(freed)),
    ])
    .with_grid(grid)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::modules::disk_tools::walk::testing::{put, scratch};

    fn big(seed: u8, len: usize) -> Vec<u8> {
        (0..len).map(|i| seed.wrapping_add((i % 251) as u8)).collect()
    }

    #[test]
    fn identical_files_are_grouped_and_lookalikes_are_not() {
        let root = scratch("dups");
        let a = big(1, 200_000);
        put(&root.join("a.bin"), &a);
        put(&root.join("copie/a2.bin"), &a);
        put(&root.join("copie/a3.bin"), &a);
        // Même début (64 Ko) et même taille, fin différente : pas un doublon.
        let mut almost = a;
        *almost.last_mut().unwrap() ^= 0xff;
        put(&root.join("presque.bin"), &almost);
        put(&root.join("autre.bin"), &big(9, 200_000));
        put(&root.join("petit1.txt"), b"x");
        put(&root.join("petit2.txt"), b"x");
        let found = find(&root, 1024, &|_| {});
        assert_eq!(found.groups.len(), 1);
        assert_eq!(found.groups[0].files.len(), 3);
        // Sans seuil, les petits identiques comptent aussi.
        assert_eq!(find(&root, 0, &|_| {}).groups.len(), 2);
    }

    #[test]
    fn the_last_copy_can_never_be_deleted() {
        let root = scratch("dups-del");
        let data = big(3, 150_000);
        for name in ["x/1.bin", "x/2.bin", "y/3.bin"] {
            put(&root.join(name), &data);
        }
        let tool = Duplicates;
        let out = tool.run(&Input::new().with("folder", root.to_string_lossy().as_ref()).with("min_kb", 10)).unwrap();
        let sel = out.selection.unwrap();
        assert_eq!(sel.rows.len(), 3);
        assert_eq!(sel.rows.iter().filter(|r| r.checked).count(), 2, "un seul conservé d'office");
        let all: Vec<String> = sel.rows.iter().map(|r| r.key.clone()).collect();

        // On coche tout : un fichier au moins est préservé.
        let done = tool.result_action("delete", &all, &sel.context, &Input::new(), &|_| {}).unwrap();
        let remaining = all.iter().filter(|f| Path::new(f).exists()).count();
        assert_eq!(remaining, 1, "{:?}", done.grid);
        assert_eq!(done.table[0].value, "2");
    }

    #[test]
    fn modified_or_foreign_files_are_refused() {
        let root = scratch("dups-mod");
        let data = big(5, 120_000);
        put(&root.join("1.bin"), &data);
        put(&root.join("2.bin"), &data);
        let outside = scratch("dups-outside");
        put(&outside.join("secret.txt"), b"important");
        let found = find(&root, 1024, &|_| {});
        let context = serde_json::to_string(&found.groups).unwrap();
        let one = root.join("1.bin").display().to_string();
        // Fichier modifié depuis l'analyse.
        put(&root.join("1.bin"), b"autre contenu");
        let out = Duplicates.result_action("delete", std::slice::from_ref(&one), &context, &Input::new(), &|_| {}).unwrap();
        assert!(out.grid.unwrap().rows[0][0].contains("modifié"));
        assert!(Path::new(&one).exists());
        // Chemin qui n'appartient à aucun groupe.
        let foreign = outside.join("secret.txt").display().to_string();
        let out = Duplicates.result_action("delete", std::slice::from_ref(&foreign), &context, &Input::new(), &|_| {}).unwrap();
        assert!(out.grid.unwrap().rows[0][0].contains("aucun groupe"));
        assert!(Path::new(&foreign).exists());
        assert!(Duplicates.result_action("delete", &[], &context, &Input::new(), &|_| {}).is_err());
        assert!(Duplicates.run(&Input::new().with("folder", "")).is_err());
    }

    #[test]
    fn dates_are_formatted_in_french() {
        assert_eq!(date_of(Some(SystemTime::UNIX_EPOCH)), "01/01/1970");
        assert_eq!(date_of(Some(SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(20_423 * 86_400))), "01/12/2025");
    }
}
