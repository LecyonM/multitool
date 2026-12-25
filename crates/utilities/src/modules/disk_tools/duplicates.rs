//! « Détecteur de doublons » : fichiers strictement identiques dans un dossier, avec suppression au
//! choix. Deux fichiers sont des doublons s'ils ont la même taille **et** la même empreinte SHA-256.
//!
//! Garde-fou : au moment de supprimer, chaque fichier coché doit encore avoir au moins un jumeau
//! identique présent (revérifié par empreinte) ; on ne peut donc jamais supprimer toutes les
//! copies d'un même fichier, même en cochant tout.
//!
//! Second mode, « images semblables » : la même photo redimensionnée, recompressée ou légèrement retouchée
//! (empreinte visuelle de `image_hash.rs`). Rien n'est coché d'avance, et la dernière image d'un groupe n'est
//! jamais supprimée (on revérifie que les autres sont toujours là et inchangées depuis l'analyse).

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime};

use multitool_core::i18n::tr;
use multitool_core::tf;
use multitool_core::{
    format_size, Field, Grid, Input, Output, ProgressUpdate, ResultAction, Selection, Utility,
    UtilityError, UtilityInfo,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};

use super::image_hash::{self, Fingerprint};
use super::walk::{home_dir, is_link, split_for_display, walk_files, Limits};

pub struct Duplicates;

const PARTIAL: usize = 64 * 1024;
/// Plafond d'affichage : au-delà, la liste serait inutilisable.
const MAX_GROUPS: usize = 2000;
/// Images examinées au plus (au-delà, le plus gros de l'analyse serait trop long) et durée maximale du calcul des empreintes.
const MAX_IMAGES: usize = 20_000;
const MAX_FINGERPRINT_TIME: std::time::Duration = std::time::Duration::from_secs(15 * 60);

impl Utility for Duplicates {
    fn info(&self) -> UtilityInfo {
        UtilityInfo::new(
            "duplicates",
            tr("Détecteur de doublons", "Duplicate finder"),
            tr("Trouve les fichiers strictement identiques dans un dossier, ou les images semblables (même photo redimensionnée ou recompressée), et vous laisse supprimer les copies en trop.", "Finds strictly identical files in a folder, or similar images (the same photo resized or recompressed), and lets you delete the extra copies."),
            tr("Fichiers", "Files"),
        ).order(20)
    }

    fn fields(&self) -> Vec<Field> {
        let mut folder = Field::folder("folder", tr("Dossier à analyser", "Folder to analyse"));
        if let Some(home) = home_dir() {
            folder = folder.default_value(json!(home.join("Documents").to_string_lossy()));
        }
        vec![
            folder,
            Field::select(
                "mode",
                tr("Que chercher ?", "What to look for?"),
                &[
                    ("identical", tr("Fichiers identiques, octet pour octet", "Identical files, byte for byte")),
                    ("similar", tr("Images semblables : même photo redimensionnée ou recompressée", "Similar images: the same photo resized or recompressed")),
                ],
            )
            .default_value(json!("identical")),
            Field::select(
                "sensitivity",
                tr("Sensibilité (images semblables seulement)", "Sensitivity (similar images only)"),
                &[
                    ("strict", tr("Stricte : même image, seulement redimensionnée ou recompressée", "Strict: same image, only resized or recompressed")),
                    ("normal", tr("Normale : retouche légère (luminosité, contraste, petit recadrage)", "Normal: light editing (brightness, contrast, small crop)")),
                    ("large", tr("Large : à vérifier de près (même scène, cadrage voisin)", "Wide: check closely (same scene, similar framing)")),
                ],
            )
            .default_value(json!("normal")),
            Field::number("min_kb", tr("Ignorer les fichiers de moins de (Ko)", "Ignore files smaller than (KB)"))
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
            return Err(UtilityError::InvalidInput(tr("Choisissez le dossier à analyser.", "Choose the folder to analyse.").into()));
        }
        let root = PathBuf::from(text.trim().trim_matches('"'));
        if !root.is_dir() {
            return Err(UtilityError::InvalidInput(tr("Dossier introuvable : vérifiez le chemin.", "Folder not found: check the path.").into()));
        }
        let min = (input.number("min_kb").unwrap_or(100.0).max(0.0) * 1024.0) as u64;
        match input.string("mode").as_str() {
            "" | "identical" => Ok(find(&root, min, progress).into_output(&root)),
            "similar" => {
                let threshold = match input.string("sensitivity").as_str() {
                    "strict" => image_hash::STRICT,
                    "large" => image_hash::LARGE,
                    _ => image_hash::NORMAL,
                };
                Ok(find_similar(&root, min, threshold, progress).into_output(&root))
            }
            other => Err(UtilityError::InvalidInput(tf!("Mode inconnu : « {other} ».", "Unknown mode: “{other}”."))),
        }
    }

    fn result_action(
        &self,
        action: &str,
        keys: &[String],
        context: &str,
        _input: &Input,
        progress: &dyn Fn(ProgressUpdate),
    ) -> Result<Output, UtilityError> {
        if !matches!(action, "delete" | "delete_similar") {
            return Err(UtilityError::NotFound(tf!("action « {action} »", "action “{action}”")));
        }
        if keys.is_empty() {
            return Err(UtilityError::InvalidInput(tr("Cochez au moins un fichier à supprimer.", "Tick at least one file to delete.").into()));
        }
        let lost = || UtilityError::Failed(tr("Le contexte est perdu : relancez l'analyse.", "The context is lost: run the analysis again.").into());
        if action == "delete_similar" {
            let groups: Vec<SimGroup> = serde_json::from_str(context).map_err(|_| lost())?;
            return Ok(delete_similar(&groups, keys, progress));
        }
        let groups: Vec<Group> = serde_json::from_str(context).map_err(|_| lost())?;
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
        |s| progress(ProgressUpdate::indeterminate(tf!("Parcours : {} fichiers vus", "Scan: {} files seen", s.files))),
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
                tf!("Comparaison : {done} fichiers sur {total}", "Comparison: {done} files out of {total}"),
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

/// Une image d'un groupe d'images semblables, avec de quoi vérifier avant de supprimer qu'elle n'a pas changé.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SimFile {
    pub path: String,
    pub size: u64,
    /// Date de modification en secondes depuis 1970 (0 si inconnue).
    pub modified: u64,
    pub width: u32,
    pub height: u32,
    /// Écart d'empreinte avec la première image du groupe (la plus grande).
    pub distance: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SimGroup {
    /// La plus grande image d'abord (la meilleure qualité), puis les autres de la plus grande à la plus petite.
    pub files: Vec<SimFile>,
}

impl SimGroup {
    /// Place récupérable si on ne garde que la première image.
    fn waste(&self) -> u64 {
        self.files.iter().skip(1).map(|f| f.size).sum()
    }
}

#[derive(Debug, Default)]
pub struct SimilarFound {
    pub groups: Vec<SimGroup>,
    /// Images dont l'empreinte a pu être calculée.
    pub compared: u64,
    pub too_flat: u64,
    /// Fichiers d'image écartés (illisibles, trop grands, format invalide) avec la raison, quelques exemples seulement.
    pub unreadable: u64,
    pub examples: Vec<String>,
    pub truncated: bool,
    pub cut_short: bool,
}

fn modified_secs(meta: &fs::Metadata) -> u64 {
    meta.modified().ok().and_then(|m| m.duration_since(SystemTime::UNIX_EPOCH).ok()).map_or(0, |d| d.as_secs())
}

/// Cherche les images semblables : empreinte visuelle de chaque image, puis regroupement autour de la plus grande
/// image encore libre (une image n'est jamais dans deux groupes, et une chaîne A~B~C ne rassemble pas A et C).
pub fn find_similar(root: &Path, min_size: u64, threshold: u32, progress: &dyn Fn(ProgressUpdate)) -> SimilarFound {
    let mut found = SimilarFound::default();
    let mut images: Vec<(PathBuf, u64, u64)> = Vec::new();
    let stats = walk_files(
        root,
        &Limits::default(),
        |path, size, meta| {
            if size > 0 && size >= min_size && image_hash::is_image(path) {
                if images.len() >= MAX_IMAGES {
                    found.truncated = true;
                } else {
                    images.push((path.to_path_buf(), size, modified_secs(meta)));
                }
            }
        },
        |s| progress(ProgressUpdate::indeterminate(tf!("Parcours : {} fichiers vus", "Scan: {} files seen", s.files))),
    );
    found.truncated |= stats.truncated;

    let started = Instant::now();
    let total = images.len();
    let mut prints: Vec<(SimFile, Fingerprint)> = Vec::with_capacity(total);
    for (index, (path, size, modified)) in images.into_iter().enumerate() {
        if started.elapsed() > MAX_FINGERPRINT_TIME {
            found.cut_short = true;
            break;
        }
        progress(ProgressUpdate::new(index as f64 / total.max(1) as f64, tf!("Empreintes visuelles : image {} sur {total}", "Visual fingerprints: image {} of {total}", index + 1)));
        match image_hash::fingerprint(&path) {
            Ok(print) => {
                let file = SimFile { path: path.display().to_string(), size, modified, width: print.width, height: print.height, distance: 0 };
                prints.push((file, print));
            }
            Err(reason) if image_hash::is_too_flat(&reason) => found.too_flat += 1,
            Err(reason) => {
                found.unreadable += 1;
                if found.examples.len() < 5 {
                    found.examples.push(tf!("{} : {reason}", "{}: {reason}", path.display()));
                }
            }
        }
    }
    found.compared = prints.len() as u64;

    // Les plus grandes images d'abord : c'est autour d'elles que les groupes se forment.
    prints.sort_by(|a, b| {
        b.1.pixels().cmp(&a.1.pixels()).then_with(|| b.0.size.cmp(&a.0.size)).then_with(|| a.0.path.cmp(&b.0.path))
    });
    let mut taken = vec![false; prints.len()];
    for leader in 0..prints.len() {
        if taken[leader] {
            continue;
        }
        let mut members = vec![prints[leader].0.clone()];
        for other in leader + 1..prints.len() {
            if taken[other] {
                continue;
            }
            let distance = prints[leader].1.distance(&prints[other].1);
            if distance <= threshold {
                taken[other] = true;
                members.push(SimFile { distance, ..prints[other].0.clone() });
            }
        }
        if members.len() > 1 {
            taken[leader] = true;
            found.groups.push(SimGroup { files: members });
        }
    }
    found.groups.sort_by(|a, b| b.waste().cmp(&a.waste()).then_with(|| a.files[0].path.cmp(&b.files[0].path)));
    if found.groups.len() > MAX_GROUPS {
        found.truncated = true;
        found.groups.truncate(MAX_GROUPS);
    }
    found
}

impl SimilarFound {
    fn into_output(self, root: &Path) -> Output {
        let wasted: u64 = self.groups.iter().map(SimGroup::waste).sum();
        let mut selection = Selection::new(
            &tf!("Images semblables trouvées dans {}", "Similar images found in {}", root.display()),
            &[tr("Groupe", "Group"), tr("Fichier", "File"), tr("Dossier", "Folder"), tr("Dimensions", "Dimensions"), tr("Taille", "Size"), tr("Modifié le", "Modified on"), tr("Ressemblance", "Likeness")],
        );
        selection.empty_message = tr("Aucune image semblable : essayez une sensibilité plus large.", "No similar images: try a wider sensitivity.").into();
        for (index, group) in self.groups.iter().enumerate() {
            for (position, file) in group.files.iter().enumerate() {
                let (name, folder) = split_for_display(Path::new(&file.path));
                let when = (file.modified > 0).then(|| SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(file.modified));
                let likeness = if position == 0 {
                    tr("Référence (la plus grande)", "Reference (the largest)").to_string()
                } else {
                    format!("{} %", image_hash::similarity_percent(file.distance))
                };
                // Rien n'est coché d'avance : deux images semblables ne sont pas la même image.
                selection.push(
                    file.path.clone(),
                    vec![format!("{}", index + 1), name, folder, format!("{} × {}", file.width, file.height), format_size(file.size), date_of(when), likeness],
                    false,
                );
            }
        }
        selection.context = serde_json::to_string(&self.groups).unwrap_or_default();
        selection.actions = vec![ResultAction::new("delete_similar", tr("Supprimer définitivement les images cochées", "Permanently delete the ticked images"))
            .danger()
            .selecting(1, None)
            .confirm(tr("Supprimer définitivement {n} image(s) ? Elles ne passent pas par la corbeille et ne sont pas strictement identiques à celles qui restent. Au moins une image de chaque groupe est toujours conservée.", "Permanently delete {n} image(s)? They do not go through the recycle bin and are not strictly identical to the ones that remain. At least one image of each group is always kept."))];
        let mut text = String::from(tr("Dans chaque groupe, la première image est la plus grande (en général la meilleure qualité). Ces images se ressemblent mais ne sont pas identiques : regardez-les avant de supprimer. Aucune case n'est cochée d'avance. Une image n'est jamais supprimée s'il n'en reste pas une autre du groupe, présente et inchangée depuis l'analyse.", "In each group, the first image is the largest (usually the best quality). These images look alike but are not identical: look at them before deleting. No box is ticked in advance. An image is never deleted unless another image of the group is left, present and unchanged since the analysis."));
        text.push_str(tr("\nLes images tournées ou retournées ne sont pas reconnues comme semblables ; la rotation enregistrée dans la photo (EXIF) n'est pas appliquée.", "\nImages that are rotated or flipped are not recognised as similar; the rotation stored in the photo (EXIF) is not applied."));
        if self.truncated {
            text.push_str(&tf!("\nL'analyse est limitée à {MAX_IMAGES} images et à {MAX_GROUPS} groupes, et le parcours peut avoir été interrompu : relancez sur un dossier plus petit pour le reste.", "\nThe analysis is limited to {MAX_IMAGES} images and {MAX_GROUPS} groups, and the scan may have been interrupted: run it again on a smaller folder for the rest."));
        }
        if self.cut_short {
            text.push_str(tr("\nLe calcul a dépassé 15 minutes et s'est arrêté : seules les images déjà examinées sont comparées.", "\nThe computation exceeded 15 minutes and stopped: only the images already examined are compared."));
        }
        if !self.examples.is_empty() {
            text.push_str(tr("\nImages écartées, par exemple :\n", "\nImages set aside, for example:\n"));
            text.push_str(&self.examples.join("\n"));
        }
        let mut rows = vec![
            (tr("Images comparées", "Images compared"), self.compared.to_string()),
            (tr("Groupes d'images semblables", "Groups of similar images"), self.groups.len().to_string()),
            (tr("Espace récupérable", "Recoverable space"), format_size(wasted)),
        ];
        if self.too_flat > 0 {
            rows.push((tr("Images trop uniformes (non comparées)", "Images too uniform (not compared)"), self.too_flat.to_string()));
        }
        if self.unreadable > 0 {
            rows.push((tr("Images illisibles ou invalides", "Unreadable or invalid images"), self.unreadable.to_string()));
        }
        Output::table(rows).with_selection(selection).with_text(text)
    }
}

/// Taille et date de modification d'un fichier ordinaire (jamais un lien), ou `None` s'il n'existe plus ou n'en est plus un.
fn stamp(path: &str) -> Option<(u64, u64)> {
    let meta = fs::symlink_metadata(path).ok()?;
    (meta.is_file() && !is_link(&meta)).then(|| (meta.len(), modified_secs(&meta)))
}

/// Supprime les images cochées d'un groupe d'images semblables, après avoir vérifié pour chacune qu'elle n'a pas changé
/// depuis l'analyse et qu'une autre image du groupe est toujours là, inchangée ; renvoie le compte rendu.
fn delete_similar(groups: &[SimGroup], keys: &[String], progress: &dyn Fn(ProgressUpdate)) -> Output {
    let mut grid = Grid::new(&[tr("Résultat", "Result"), tr("Fichier", "File")]);
    let (mut deleted, mut freed, mut refused) = (0u64, 0u64, 0u64);
    // Les moins bonnes images d'abord : si tout est coché, c'est la meilleure (la première du groupe) qui reste.
    let rank = |key: &String| groups.iter().find_map(|g| g.files.iter().position(|f| &f.path == key)).unwrap_or(0);
    let mut ordered: Vec<&String> = keys.iter().collect();
    ordered.sort_by_key(|key| std::cmp::Reverse(rank(key)));
    for (index, key) in ordered.into_iter().enumerate() {
        progress(ProgressUpdate::new(index as f64 / keys.len() as f64, tf!("Vérification et suppression : {} sur {}", "Checking and deleting: {} of {}", index + 1, keys.len())));
        let verdict = (|| -> Result<u64, String> {
            let group = groups.iter().find(|g| g.files.iter().any(|f| &f.path == key)).ok_or(tr("ne fait partie d'aucun groupe trouvé", "is not part of any group found"))?;
            let file = group.files.iter().find(|f| &f.path == key).ok_or(tr("ne fait partie d'aucun groupe trouvé", "is not part of any group found"))?;
            match stamp(key) {
                None => return Err(tr("n'existe plus ou n'est plus un fichier ordinaire", "no longer exists or is no longer an ordinary file").into()),
                Some(now) if now != (file.size, file.modified) => return Err(tr("a été modifié depuis l'analyse", "was modified since the analysis").into()),
                Some(_) => {}
            }
            // Une autre image du groupe doit être encore là et inchangée (celles déjà supprimées ne comptent plus).
            let survivor = group.files.iter().filter(|f| &f.path != key).any(|f| stamp(&f.path) == Some((f.size, f.modified)));
            if !survivor {
                return Err(tr("dernière image du groupe conservée par sécurité", "last image of the group kept for safety").into());
            }
            fs::remove_file(key).map_err(|e| e.to_string())?;
            Ok(file.size)
        })();
        match verdict {
            Ok(size) => {
                deleted += 1;
                freed += size;
                grid.push(vec![tr("Supprimée", "Deleted").into(), key.clone()]);
            }
            Err(reason) => {
                refused += 1;
                grid.push(vec![tf!("Conservée : {reason}", "Kept: {reason}"), key.clone()]);
            }
        }
    }
    Output::table(vec![(tr("Supprimées", "Deleted"), deleted.to_string()), (tr("Conservées", "Kept"), refused.to_string()), (tr("Espace libéré", "Space freed"), format_size(freed))]).with_grid(grid)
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
    tf!("{day:02}/{month:02}/{year}", "{year}-{month:02}-{day:02}")
}

impl Found {
    /// Présente les groupes de doublons dans un tableau à cocher, avec la place qui serait récupérée.
    fn into_output(self, root: &Path) -> Output {
        let wasted: u64 = self.groups.iter().map(|g| g.size * (g.files.len() as u64 - 1)).sum();
        let mut selection = Selection::new(
            &tf!("Doublons trouvés dans {}", "Duplicates found in {}", root.display()),
            &[tr("Groupe", "Group"), tr("Fichier", "File"), tr("Dossier", "Folder"), tr("Taille", "Size"), tr("Modifié le", "Modified on")],
        );
        selection.empty_message = tr("Aucun doublon : tous les fichiers sont différents.", "No duplicates: all the files are different.").into();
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
        selection.actions = vec![ResultAction::new("delete", tr("Supprimer définitivement les fichiers cochés", "Permanently delete the ticked files"))
            .danger()
            .selecting(1, None)
            .confirm(tr("Supprimer définitivement {n} fichier(s) ? Ils ne passent pas par la corbeille. Au moins une copie de chaque groupe est toujours conservée.", "Permanently delete {n} file(s)? They do not go through the recycle bin. At least one copy of each group is always kept."))];
        let mut text = String::from(tr("Dans chaque groupe, le fichier le plus ancien est conservé (décoché) et les autres sont cochés : vérifiez avant de supprimer. Un fichier n'est jamais supprimé s'il n'en reste pas une copie identique.", "In each group, the oldest file is kept (unticked) and the others are ticked: check before deleting. A file is never deleted unless an identical copy is left."));
        if self.truncated {
            text.push_str(tr("\nLa liste est limitée aux 2000 groupes les plus lourds (ou l'analyse a été interrompue).", "\nThe list is limited to the 2,000 heaviest groups (or the analysis was interrupted)."));
        }
        Output::table(vec![
            (tr("Fichiers examinés", "Files examined"), self.scanned.to_string()),
            (tr("Groupes de doublons", "Duplicate groups"), self.groups.len().to_string()),
            (tr("Espace récupérable", "Recoverable space"), format_size(wasted)),
        ])
        .with_selection(selection)
        .with_text(text)
    }
}

/// Supprime les fichiers cochés, après avoir revérifié pour chacun qu'il reste au moins un exemplaire identique ; renvoie le compte rendu.
fn delete(groups: &[Group], keys: &[String], progress: &dyn Fn(ProgressUpdate)) -> Output {
    let mut grid = Grid::new(&[tr("Résultat", "Result"), tr("Fichier", "File")]);
    let (mut deleted, mut freed, mut refused) = (0u64, 0u64, 0u64);
    for (index, key) in keys.iter().enumerate() {
        progress(ProgressUpdate::new(index as f64 / keys.len() as f64, tf!("Vérification et suppression : {} sur {}", "Checking and deleting: {} of {}", index + 1, keys.len())));
        let verdict = (|| -> Result<u64, String> {
            let group = groups
                .iter()
                .find(|g| g.files.contains(key))
                .ok_or(tr("ne fait partie d'aucun groupe trouvé", "is not part of any group found"))?;
            let meta = fs::symlink_metadata(key).map_err(|_| tr("n'existe plus", "no longer exists"))?;
            if !meta.is_file() || is_link(&meta) {
                return Err(tr("n'est plus un fichier ordinaire", "is no longer an ordinary file").into());
            }
            if hash_file(Path::new(key), None).as_deref() != Some(group.sha256.as_str()) {
                return Err(tr("a été modifié depuis l'analyse", "was modified since the analysis").into());
            }
            // Un jumeau encore présent et vraiment identique doit rester (ceux déjà supprimés ne comptent plus) :
            // si tout est coché, la dernière copie est donc épargnée.
            let survivor = group.files.iter().filter(|f| *f != key).any(|f| {
                fs::symlink_metadata(f).is_ok_and(|m| m.is_file() && !is_link(&m))
                    && hash_file(Path::new(f), None).as_deref() == Some(group.sha256.as_str())
            });
            if !survivor {
                return Err(tr("dernière copie conservée par sécurité", "last copy kept for safety").into());
            }
            fs::remove_file(key).map_err(|e| e.to_string())?;
            Ok(group.size)
        })();
        match verdict {
            Ok(size) => {
                deleted += 1;
                freed += size;
                grid.push(vec![tr("Supprimé", "Deleted").into(), key.clone()]);
            }
            Err(reason) => {
                refused += 1;
                grid.push(vec![tf!("Conservé : {reason}", "Kept: {reason}"), key.clone()]);
            }
        }
    }
    Output::table(vec![
        (tr("Supprimés", "Deleted"), deleted.to_string()),
        (tr("Conservés", "Kept"), refused.to_string()),
        (tr("Espace libéré", "Space freed"), format_size(freed)),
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

    // ---------- images semblables ----------

    use crate::modules::disk_tools::image_hash::testing::{save_jpeg, save_png, scene};

    fn similar_input(root: &Path, sensitivity: &str) -> Input {
        Input::new().with("folder", root.to_string_lossy().as_ref()).with("mode", "similar").with("sensitivity", sensitivity).with("min_kb", 0)
    }

    /// Dossier d'essai : une photo en PNG, la même en JPEG et en vignette, deux autres images, un aplat, un faux JPEG et un texte.
    fn photo_folder(name: &str) -> PathBuf {
        let root = scratch(name);
        let base = scene(1, 480, 360);
        save_png(&base, &root.join("vacances/plage.png"));
        save_jpeg(&base, &root.join("envoi/plage-web.jpg"), 60);
        save_png(&image::imageops::resize(&base, 120, 90, image::imageops::FilterType::Triangle), &root.join("miniatures/plage.png"));
        save_png(&scene(2, 480, 360), &root.join("vacances/montagne.png"));
        save_png(&scene(3, 480, 360), &root.join("vacances/ville.png"));
        save_png(&image::RgbImage::from_pixel(200, 200, image::Rgb([30, 30, 30])), &root.join("noir.png"));
        put(&root.join("casse.jpg"), b"pas une image");
        put(&root.join("notes.txt"), b"x");
        root
    }

    fn names(out: &Output) -> Vec<String> {
        out.selection.as_ref().unwrap().rows.iter().map(|r| r.cells[1].clone()).collect()
    }

    #[test]
    fn the_same_photo_in_three_sizes_is_one_group_and_nothing_is_checked() {
        let root = photo_folder("sim-group");
        let out = Duplicates.run(&similar_input(&root, "normal")).unwrap();
        let sel = out.selection.as_ref().unwrap();
        assert_eq!(names(&out), ["plage.png", "plage-web.jpg", "plage.png"], "{:?}", sel.rows);
        assert_eq!(sel.rows[0].cells[3], "480 × 360");
        assert_eq!(sel.rows[0].cells[6], "Référence (la plus grande)");
        assert_eq!(sel.rows[2].cells[3], "120 × 90");
        assert!(sel.rows[1].cells[6].ends_with(" %") && !sel.rows[1].cells[6].starts_with("Réf"));
        assert!(sel.rows.iter().all(|r| !r.checked), "rien n'est coché d'avance");
        assert_eq!(sel.rows[0].cells[0], "1");
        let table: Vec<(&str, &str)> = out.table.iter().map(|e| (e.label.as_str(), e.value.as_str())).collect();
        assert!(table.contains(&("Images comparées", "5")), "{table:?}");
        assert!(table.contains(&("Groupes d'images semblables", "1")));
        assert!(table.contains(&("Images trop uniformes (non comparées)", "1")));
        assert!(table.contains(&("Images illisibles ou invalides", "1")));
        let text = &out.text;
        assert!(text.contains("casse.jpg : format d'image non reconnu") && text.contains("Aucune case n'est cochée"), "{text}");
        assert_eq!(sel.actions[0].id, "delete_similar");
    }

    #[test]
    fn the_sensitivity_decides_how_much_retouching_is_still_the_same_photo() {
        let root = scratch("sim-sens");
        let base = scene(5, 480, 360);
        save_png(&base, &root.join("a.png"));
        save_png(&image::imageops::contrast(&base, 20.0), &root.join("b.png"));
        assert!(Duplicates.run(&similar_input(&root, "strict")).unwrap().selection.unwrap().rows.is_empty());
        assert_eq!(Duplicates.run(&similar_input(&root, "normal")).unwrap().selection.unwrap().rows.len(), 2);
        assert_eq!(Duplicates.run(&similar_input(&root, "large")).unwrap().selection.unwrap().rows.len(), 2);
        // Sensibilité inconnue : la normale.
        assert_eq!(Duplicates.run(&similar_input(&root, "?")).unwrap().selection.unwrap().rows.len(), 2);
        // Un dossier sans image semblable : message, pas d'erreur.
        let alone = scratch("sim-alone");
        save_png(&scene(8, 200, 200), &alone.join("seule.png"));
        let out = Duplicates.run(&similar_input(&alone, "large")).unwrap();
        assert!(out.selection.unwrap().rows.is_empty());
        assert_eq!(out.table[1].value, "0");
    }

    #[test]
    fn small_images_and_other_files_are_left_out() {
        let root = photo_folder("sim-min");
        let size = |name: &str| std::fs::metadata(root.join(name)).unwrap().len();
        let smallest = size("miniatures/plage.png").min(size("envoi/plage-web.jpg"));
        let out = Duplicates.run(&similar_input(&root, "normal").with("min_kb", (smallest + 1) as f64 / 1024.0)).unwrap();
        // La plus petite des trois images est écartée par le seuil : le groupe n'en garde que deux.
        let kept = out.selection.as_ref().unwrap().rows.len();
        assert_eq!(kept, 2, "{:?}", names(&out));
        assert!(Duplicates.run(&Input::new().with("folder", root.to_string_lossy().as_ref()).with("mode", "bizarre")).is_err());
        // Le mode par défaut reste la recherche de fichiers identiques.
        let default = Duplicates.run(&Input::new().with("folder", root.to_string_lossy().as_ref()).with("min_kb", 0)).unwrap();
        assert_eq!(default.table[1].label, "Groupes de doublons");
    }

    #[test]
    fn the_last_image_of_a_group_is_never_deleted() {
        let root = photo_folder("sim-del");
        let out = Duplicates.run(&similar_input(&root, "normal")).unwrap();
        let sel = out.selection.unwrap();
        let all: Vec<String> = sel.rows.iter().map(|r| r.key.clone()).collect();
        assert_eq!(all.len(), 3);
        let done = Duplicates.result_action("delete_similar", &all, &sel.context, &Input::new(), &|_| {}).unwrap();
        assert_eq!(all.iter().filter(|f| Path::new(f).exists()).count(), 1, "{:?}", done.grid);
        assert_eq!(done.table[0].value, "2");
        assert!(done.grid.unwrap().rows.iter().any(|r| r[0].contains("dernière image")));
        // Cocher tout ne fait pas perdre la meilleure image : c'est la plus grande qui reste.
        assert!(Path::new(&all[0]).exists() && all[0].ends_with("plage.png") && !Path::new(&all[2]).exists());
        // Les autres images du dossier n'ont pas été touchées.
        assert!(root.join("vacances/montagne.png").exists() && root.join("vacances/ville.png").exists());
        // Les mauvaises actions et listes vides sont refusées.
        assert!(Duplicates.result_action("delete_similar", &[], &sel.context, &Input::new(), &|_| {}).is_err());
        assert!(Duplicates.result_action("delete_similar", &all, "pas du json", &Input::new(), &|_| {}).is_err());
        assert!(Duplicates.result_action("autre", &all, &sel.context, &Input::new(), &|_| {}).is_err());
    }

    #[test]
    fn modified_or_foreign_images_are_refused() {
        let root = photo_folder("sim-mod");
        let out = Duplicates.run(&similar_input(&root, "normal")).unwrap();
        let sel = out.selection.unwrap();
        let reference = sel.rows[0].key.clone();
        let web = sel.rows[1].key.clone();
        let thumb = sel.rows[2].key.clone();
        // L'image à supprimer a changé depuis l'analyse : refus.
        put(Path::new(&web), b"remplace par autre chose");
        let out = Duplicates.result_action("delete_similar", std::slice::from_ref(&web), &sel.context, &Input::new(), &|_| {}).unwrap();
        assert!(out.grid.unwrap().rows[0][0].contains("modifié"));
        assert!(Path::new(&web).exists());
        // Les images qui devaient rester ont changé ou disparu : on ne supprime pas la dernière « bonne » image.
        std::fs::remove_file(&reference).unwrap();
        let out = Duplicates.result_action("delete_similar", std::slice::from_ref(&thumb), &sel.context, &Input::new(), &|_| {}).unwrap();
        assert!(out.grid.unwrap().rows[0][0].contains("dernière image"), "web modifiée et référence absente");
        assert!(Path::new(&thumb).exists());
        // Une image absente, un fichier hors groupes.
        let out = Duplicates.result_action("delete_similar", std::slice::from_ref(&reference), &sel.context, &Input::new(), &|_| {}).unwrap();
        assert!(out.grid.unwrap().rows[0][0].contains("n'existe plus"));
        let foreign = root.join("vacances/montagne.png").display().to_string();
        let out = Duplicates.result_action("delete_similar", std::slice::from_ref(&foreign), &sel.context, &Input::new(), &|_| {}).unwrap();
        assert!(out.grid.unwrap().rows[0][0].contains("aucun groupe"));
        assert!(Path::new(&foreign).exists());
    }

    #[test]
    fn dates_are_formatted_in_french() {
        assert_eq!(date_of(Some(SystemTime::UNIX_EPOCH)), "01/01/1970");
        assert_eq!(date_of(Some(SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(20_423 * 86_400))), "01/12/2025");
    }


    #[test]
    fn the_english_report_has_english_labels_and_reasons() {
        use multitool_core::i18n::{with_lang, Lang};
        with_lang(Lang::En, || {
            // Images semblables.
            let root = photo_folder("sim-english");
            let out = Duplicates.run(&similar_input(&root, "normal")).unwrap();
            let sel = out.selection.as_ref().unwrap();
            assert_eq!(sel.columns, ["Group", "File", "Folder", "Dimensions", "Size", "Modified on", "Likeness"]);
            assert_eq!(sel.rows[0].cells[6], "Reference (the largest)");
            assert!(sel.rows[1].cells[6].ends_with(" %"));
            let table: Vec<(&str, &str)> = out.table.iter().map(|e| (e.label.as_str(), e.value.as_str())).collect();
            assert!(table.contains(&("Images compared", "5")), "{table:?}");
            assert!(table.contains(&("Groups of similar images", "1")));
            assert!(table.contains(&("Images too uniform (not compared)", "1")), "the flat image is still recognised");
            assert!(table.contains(&("Unreadable or invalid images", "1")));
            assert!(out.text.contains("casse.jpg: unrecognised image format") && out.text.contains("No box is ticked"), "{}", out.text);
            assert_eq!(sel.actions[0].label, "Permanently delete the ticked images");
            let foreign = scratch("sim-english-outside").join("x.png");
            put(&foreign, b"x");
            let foreign = foreign.to_string_lossy().into_owned();
            let refused = Duplicates.result_action("delete_similar", std::slice::from_ref(&foreign), &sel.context, &Input::new(), &|_| {}).unwrap();
            assert_eq!(refused.grid.as_ref().unwrap().columns, ["Result", "File"]);
            assert_eq!(refused.grid.unwrap().rows[0][0], "Kept: is not part of any group found");

            // Fichiers identiques.
            let root = scratch("dups-english");
            let data = big(3, 150_000);
            for name in ["x/1.bin", "x/2.bin"] {
                put(&root.join(name), &data);
            }
            let out = Duplicates.run(&Input::new().with("folder", root.to_string_lossy().as_ref()).with("min_kb", 10)).unwrap();
            let sel = out.selection.as_ref().unwrap();
            assert_eq!(sel.columns, ["Group", "File", "Folder", "Size", "Modified on"]);
            let all: Vec<String> = sel.rows.iter().map(|r| r.key.clone()).collect();
            let done = Duplicates.result_action("delete", &all, &sel.context, &Input::new(), &|_| {}).unwrap();
            let grid = done.grid.unwrap();
            let results: Vec<&str> = grid.rows.iter().map(|r| r[0].as_str()).collect();
            assert!(results.contains(&"Deleted") && results.contains(&"Kept: last copy kept for safety"), "{results:?}");
            assert_eq!(done.table[0].label, "Deleted");
            assert_eq!(done.table[2].label, "Space freed");
            let none = Duplicates.run(&Input::new().with("folder", "")).unwrap_err().to_string();
            assert!(none.contains("Choose the folder to analyse"), "{none}");
        });
    }

    #[test]
    fn dates_are_formatted_in_iso_order_in_english() {
        use multitool_core::i18n::{with_lang, Lang};
        let time = Some(SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(20_423 * 86_400));
        assert_eq!(with_lang(Lang::En, || date_of(time)), "2025-12-01");
    }
}
