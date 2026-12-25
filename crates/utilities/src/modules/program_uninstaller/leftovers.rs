//! Recherche des restes d'un programme (dossiers, fichiers, clés de registre) et suppression sûre.
//!
//! Règle d'or : **on ne supprime jamais que ce que la recherche vient de trouver**. À la suppression,
//! la recherche est refaite et seuls les éléments demandés qui y figurent encore sont traités ;
//! s'y ajoutent des garde-fous sur l'emplacement (jamais une racine, jamais hors des dossiers fouillés).

use std::collections::HashSet;
use std::fs;
use std::path::{Component, Path, PathBuf};

use super::program::{core_name, normalize, Program};
use super::system::{System, SOFTWARE_ROOTS, UNINSTALL_ROOTS};

use multitool_core::i18n::tr;
use multitool_core::tf;

/// Nature d'un reste trouvé : détermine le mode de suppression (dossier, fichier ou clé de registre).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Folder,
    File,
    RegistryKey,
}

impl Kind {
    /// Libellé français du type de reste (dossier, fichier, clé de registre).
    pub fn label(self) -> &'static str {
        match self {
            Kind::Folder => tr("Dossier", "Folder"),
            Kind::File => tr("Fichier", "File"),
            Kind::RegistryKey => tr("Clé de registre", "Registry key"),
        }
    }
}

/// Degré de certitude qu'un élément appartient bien au programme ; pilote la case cochée ou non par défaut.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Confidence {
    /// Nom identique, dossier d'installation ou entrée de désinstallation : coché d'office.
    High,
    /// Nom voisin : à vérifier par l'utilisateur, décoché d'office.
    Medium,
}

/// Un reste détecté par [`scan`], tel que proposé puis, au besoin, supprimé par [`delete`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Leftover {
    pub kind: Kind,
    /// Chemin de fichier ou de clé de registre.
    pub location: String,
    /// Taille en octets (toujours 0 pour une clé de registre).
    pub size: u64,
    pub confidence: Confidence,
}

impl Leftover {
    /// Identifiant stable renvoyé par l'interface : `file:…` ou `reg:…`.
    pub fn key(&self) -> String {
        match self.kind {
            Kind::RegistryKey => format!("reg:{}", self.location),
            _ => format!("file:{}", self.location),
        }
    }
}

/// Noms trop génériques : partagés par de nombreux programmes, on ne les propose jamais.
const GENERIC: &[&str] = &[
    "microsoft", "windows", "google", "common", "commonfiles", "intel", "nvidia", "amd", "adobe",
    "apple", "oracle", "java", "packages", "programs", "program", "temp", "tmp", "system", "system32",
    "software", "data", "cache", "logs", "log", "config", "settings", "users", "default", "public",
    "desktop", "startmenu", "classes", "policies", "wow6432node", "mozilla", "realtek", "dell", "hp",
    "lenovo", "asus", "msi", "samsung", "sony", "valve", "epic", "unity", "python", "node", "nodejs",
];

/// Formes normalisées du nom du programme (complet, « cœur » sans version ni architecture, éditeur) servant à reconnaître ses restes.
struct Matcher {
    full: String,
    core: String,
    publisher: String,
}

impl Matcher {
    /// Prépare les trois formes normalisées à partir de la fiche du programme.
    fn new(program: &Program) -> Self {
        Self {
            full: normalize(&program.name),
            core: normalize(&core_name(&program.name)),
            publisher: normalize(&program.publisher),
        }
    }

    /// Un nom trop court ne permet pas de deviner : seul un nom identique compte.
    fn usable(&self) -> bool {
        self.core.chars().count() >= 3
    }

    /// Compare un nom de dossier, fichier ou clé au programme : `High` si identique, `Medium` si voisin, `None` sinon
    /// (nom trop court, générique ou égal à l'éditeur).
    fn matches(&self, candidate: &str) -> Option<Confidence> {
        let stem = Path::new(candidate)
            .file_stem()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        let c = normalize(&stem);
        let whole = normalize(candidate);
        if c.is_empty() || !self.usable() {
            return None;
        }
        if c == self.full || c == self.core || whole == self.full || whole == self.core {
            // Même un nom exact reste écarté s'il s'agit d'un nom générique (« Java », « Python »…).
            return (!GENERIC.contains(&c.as_str()) || c == self.full).then_some(Confidence::High);
        }
        if GENERIC.contains(&c.as_str()) || (!self.publisher.is_empty() && c == self.publisher) {
            return None;
        }
        // Correspondance floue : le nom cœur doit faire ≥ 4 octets ; dans le sens inverse (candidat contenu dans le nom cœur)
        // le candidat doit en faire ≥ 5, pour éviter qu'un mot court ne soit pris pour un fragment du programme.
        if self.core.len() >= 4 && (c.contains(&self.core) || (c.len() >= 5 && self.core.contains(&c))) {
            return Some(Confidence::Medium);
        }
        None
    }
}

/// Taille d'un élément (récursive pour un dossier, plafonnée pour rester rapide).
fn size_of(path: &Path) -> u64 {
    let mut total = 0u64;
    let mut stack = vec![path.to_path_buf()];
    let mut visited = 0usize;
    while let Some(current) = stack.pop() {
        let Ok(meta) = fs::symlink_metadata(&current) else {
            continue;
        };
        if meta.is_dir() && !meta.file_type().is_symlink() {
            if let Ok(entries) = fs::read_dir(&current) {
                for entry in entries.flatten() {
                    visited += 1;
                    // Plafond de 200 000 entrées pour ne pas bloquer l'interface sur un arbre gigantesque : la taille est alors partielle.
                    if visited > 200_000 {
                        return total;
                    }
                    stack.push(entry.path());
                }
            }
        } else {
            total += meta.len();
        }
    }
    total
}

/// Vrai si `path` est strictement sous `parent` (comparaison par composants ; `parent` lui-même est exclu).
fn is_inside(path: &Path, parent: &Path) -> bool {
    path != parent && path.starts_with(parent)
}

/// Cherche les restes de `program` sur la machine décrite par `system`.
pub fn scan(system: &dyn System, program: &Program) -> Vec<Leftover> {
    let matcher = Matcher::new(program);
    let registry = system.registry();
    let mut found: Vec<Leftover> = Vec::new();

    // 1. Dossier d'installation enregistré par le programme lui-même.
    let install = PathBuf::from(&program.install_location);
    if !program.install_location.is_empty() && install.exists() && safe_install_dir(&install, &system.file_roots()) {
        found.push(file_leftover(&install, Confidence::High));
    }

    // 2. Éléments directs des dossiers usuels dont le nom correspond.
    for root in system.file_roots() {
        let Ok(entries) = fs::read_dir(&root) else {
            continue;
        };
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if let Some(confidence) = matcher.matches(&name) {
                found.push(file_leftover(&entry.path(), confidence));
            }
        }
    }

    // 3. Clés de registre : `Software\Nom` et `Software\Éditeur\Nom`.
    for root in SOFTWARE_ROOTS {
        for name in registry.subkeys(root) {
            let path = format!("{root}\\{name}");
            if let Some(confidence) = matcher.matches(&name) {
                found.push(registry_leftover(&path, confidence));
            } else if !matcher.publisher.is_empty() && normalize(&name) == matcher.publisher {
                // Dossier de l'éditeur : on ne propose que la clé du produit à l'intérieur.
                for product in registry.subkeys(&path) {
                    if let Some(confidence) = matcher.matches(&product) {
                        found.push(registry_leftover(&format!("{path}\\{product}"), confidence));
                    }
                }
            }
        }
    }

    // 4. Entrée de la liste des programmes encore présente.
    if !program.key.is_empty() && registry.exists(&program.key) {
        found.push(registry_leftover(&program.key, Confidence::High));
    }

    dedupe(found)
}

/// Construit un [`Leftover`] fichier ou dossier (d'après les métadonnées, sans suivre les liens) avec sa taille.
fn file_leftover(path: &Path, confidence: Confidence) -> Leftover {
    let is_dir = fs::symlink_metadata(path).map(|m| m.is_dir()).unwrap_or(false);
    Leftover {
        kind: if is_dir { Kind::Folder } else { Kind::File },
        location: path.to_string_lossy().into_owned(),
        size: size_of(path),
        confidence,
    }
}

/// Construit un [`Leftover`] de registre ; la taille n'est pas mesurable, elle vaut 0.
fn registry_leftover(path: &str, confidence: Confidence) -> Leftover {
    Leftover {
        kind: Kind::RegistryKey,
        location: path.to_string(),
        size: 0,
        confidence,
    }
}

/// Retire les doublons et ce qui est déjà contenu dans un autre élément trouvé ; le plus fiable gagne.
fn dedupe(mut found: Vec<Leftover>) -> Vec<Leftover> {
    found.sort_by(|a, b| {
        a.location
            .to_lowercase()
            .cmp(&b.location.to_lowercase())
            .then((a.confidence as u8).cmp(&(b.confidence as u8)))
    });
    let mut kept: Vec<Leftover> = Vec::new();
    for item in found {
        let duplicate = kept.iter().any(|other| {
            if item.kind == Kind::RegistryKey {
                other.kind == Kind::RegistryKey
                    && (other.location.eq_ignore_ascii_case(&item.location)
                        || item.location.to_lowercase().starts_with(&format!("{}\\", other.location.to_lowercase())))
            } else {
                other.kind != Kind::RegistryKey
                    && (Path::new(&other.location) == Path::new(&item.location)
                        || is_inside(Path::new(&item.location), Path::new(&other.location)))
            }
        });
        if !duplicate {
            kept.push(item);
        }
    }
    kept.sort_by(|a, b| {
        (a.kind as u8, a.confidence as u8, a.location.to_lowercase())
            .cmp(&(b.kind as u8, b.confidence as u8, b.location.to_lowercase()))
    });
    kept
}

/// Un dossier d'installation personnalisé (D:\Jeux\Foo) est accepté s'il n'est pas une racine de disque
/// ni un dossier fouillé lui-même.
fn safe_install_dir(path: &Path, roots: &[PathBuf]) -> bool {
    let depth = path.components().filter(|c| matches!(c, Component::Normal(_))).count();
    path.is_absolute()
        && depth >= 2
        && !path.components().any(|c| matches!(c, Component::ParentDir))
        && !roots.iter().any(|root| root == path || root.starts_with(path))
}

/// Dernier garde-fou avant de toucher au disque.
pub fn path_is_deletable(path: &Path, program: &Program, roots: &[PathBuf]) -> bool {
    if !path.is_absolute() || path.components().any(|c| matches!(c, Component::ParentDir)) {
        return false;
    }
    let install = PathBuf::from(&program.install_location);
    if !program.install_location.is_empty() && path == install {
        return safe_install_dir(path, roots);
    }
    // Hors dossier d'installation : seulement un enfant direct d'une racine fouillée, jamais plus profond ni la racine elle-même.
    roots.iter().any(|root| is_inside(path, root) && path.parent() == Some(root.as_path()))
}

/// Clés qu'on accepte de supprimer : jamais une racine ni une clé générique de Windows.
pub fn registry_key_is_deletable(path: &str) -> bool {
    let lower = path.to_lowercase();
    let protected_exact: HashSet<String> = SOFTWARE_ROOTS
        .iter()
        .chain(UNINSTALL_ROOTS.iter())
        .map(|p| p.to_lowercase())
        .collect();
    if protected_exact.contains(&lower) {
        return false;
    }
    let under_software = SOFTWARE_ROOTS
        .iter()
        .any(|root| lower.starts_with(&format!("{}\\", root.to_lowercase())));
    if !under_software {
        return false;
    }
    // Premier composant après `HKxx\SOFTWARE` (en ignorant `WOW6432Node`) : il désigne l'éditeur ou le produit visé.
    let first_after_software = lower
        .split('\\')
        .skip(2)
        .find(|part| *part != "wow6432node")
        .unwrap_or("");
    // Refus des zones système (Microsoft, Classes, Policies…), sauf une entrée individuelle sous `…\Uninstall\`.
    !matches!(first_after_software, "" | "microsoft" | "classes" | "policies" | "clients" | "registeredapplications")
        || lower.contains("\\uninstall\\")
}

/// Bilan d'une suppression : ce qui a été effacé, ce qui a été refusé ou a échoué, et où est la sauvegarde.
#[derive(Debug, Clone, PartialEq, Eq)]
/// Éléments supprimés, avec la taille libérée (octets).
pub struct DeleteReport {
    pub deleted: Vec<(Leftover, u64)>,
    /// Éléments non traités avec la raison.
    pub skipped: Vec<(String, String)>,
    /// Dossier où la sauvegarde du registre a été écrite (si des clés ont été supprimées).
    pub backup: Option<PathBuf>,
}

/// Supprime définitivement les éléments `keys` **s'ils figurent encore** dans une nouvelle recherche.
pub fn delete(system: &dyn System, program: &Program, keys: &[String]) -> DeleteReport {
    let fresh = scan(system, program);
    let roots = system.file_roots();
    let mut report = DeleteReport {
        deleted: Vec::new(),
        skipped: Vec::new(),
        backup: None,
    };
    let mut to_delete: Vec<&Leftover> = Vec::new();
    for key in keys {
        match fresh.iter().find(|item| &item.key() == key) {
            None => report
                .skipped
                .push((key.clone(), tr("n'est plus présent ou ne correspond plus à ce programme", "is no longer present or no longer matches this program").into())),
            Some(item) => {
                let allowed = match item.kind {
                    Kind::RegistryKey => registry_key_is_deletable(&item.location),
                    _ => path_is_deletable(Path::new(&item.location), program, &roots),
                };
                if allowed {
                    to_delete.push(item);
                } else {
                    report.skipped.push((key.clone(), tr("emplacement protégé : refusé par sécurité", "protected location: refused for safety").into()));
                }
            }
        }
    }

    // Sauvegarde d'abord : on ne supprime aucune clé dont la copie n'a pas pu être écrite.
    let mut backup_failed = false;
    let registry_items: Vec<&&Leftover> = to_delete.iter().filter(|i| i.kind == Kind::RegistryKey).collect();
    let mut backup_dir = None;
    if !registry_items.is_empty() {
        let dir = system
            .backup_dir()
            .join(format!("{} - {}", timestamp(), sanitize(&program.name)));
        if fs::create_dir_all(&dir).is_ok() {
            for (index, item) in registry_items.iter().enumerate() {
                let file = dir.join(format!("{:02} - {}.reg", index + 1, sanitize(&item.location)));
                if let Err(error) = system.registry().export(&item.location, &file) {
                    report.skipped.push((item.key(), tf!("sauvegarde impossible : {error}", "backup failed: {error}")));
                    backup_failed = true;
                }
            }
            backup_dir = Some(dir);
        } else {
            backup_failed = true;
        }
    }

    for item in to_delete {
        let result = match item.kind {
            Kind::RegistryKey => {
                if backup_failed && report.skipped.iter().any(|(k, _)| k == &item.key()) {
                    continue;
                }
                if backup_dir.is_none() {
                    report.skipped.push((item.key(), tr("sauvegarde du registre impossible : clé conservée", "registry backup impossible: key kept").into()));
                    continue;
                }
                system.registry().delete_tree(&item.location)
            }
            Kind::Folder => remove_dir(Path::new(&item.location)),
            Kind::File => fs::remove_file(&item.location).map_err(|e| e.to_string()),
        };
        match result {
            Ok(()) => report.deleted.push((item.clone(), item.size)),
            Err(error) => report.skipped.push((item.key(), error)),
        }
    }
    report.backup = backup_dir;
    report
}

/// Supprime un dossier récursivement ; un lien symbolique ou une jonction est retiré sans toucher à sa cible.
/// Renvoie un message d'erreur lisible en cas d'échec.
fn remove_dir(path: &Path) -> Result<(), String> {
    // Un lien symbolique ou une jonction est supprimé lui-même, sans suivre sa cible.
    let meta = fs::symlink_metadata(path).map_err(|e| e.to_string())?;
    if meta.file_type().is_symlink() {
        return fs::remove_file(path)
            .or_else(|_| fs::remove_dir(path))
            .map_err(|e| e.to_string());
    }
    fs::remove_dir_all(path).map_err(|e| match e.kind() {
        std::io::ErrorKind::PermissionDenied => {
            tr("accès refusé (fichier utilisé ou droits administrateur nécessaires)", "access denied (file in use or administrator rights needed)").to_string()
        }
        _ => e.to_string(),
    })
}

/// Rend un texte utilisable comme nom de fichier : tout caractère hors lettres, chiffres, espace et tiret devient `_` ; 80 caractères au plus.
fn sanitize(text: &str) -> String {
    let cleaned: String = text
        .chars()
        .map(|c| if c.is_alphanumeric() || c == ' ' || c == '-' { c } else { '_' })
        .collect();
    cleaned.chars().take(80).collect::<String>().trim().to_string()
}

/// Horodatage UTC « AAAA-MM-JJ HHhMMmSS » pour nommer le dossier de sauvegarde (sans `:`, interdit dans les noms Windows).
fn timestamp() -> String {
    let seconds = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    // Jour et heure UTC lisibles sans dépendance de calendrier.
    let (days, rest) = (seconds / 86_400, seconds % 86_400);
    let (year, month, day) = civil_from_days(days as i64);
    format!("{year:04}-{month:02}-{day:02} {:02}h{:02}m{:02}", rest / 3600, rest % 3600 / 60, rest % 60)
}

/// Date civile d'un nombre de jours depuis 1970 (algorithme de H. Hinnant).
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if month <= 2 { year + 1 } else { year }, month, day)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::modules::program_uninstaller::system::fake::FakeSystem;
    use crate::modules::program_uninstaller::system::UNINSTALL_ROOTS;

    fn temp_base(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("mt-unins-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    fn put(path: &Path, bytes: usize) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, vec![b'x'; bytes]).unwrap();
    }

    /// Machine factice avec « Foo Editor » partiellement désinstallé, et des voisins à ne pas toucher.
    fn machine(name: &str) -> (FakeSystem, Program) {
        let system = FakeSystem::new(temp_base(name));
        let b = system.base.clone();
        put(&b.join("AppData/FooEditor/settings.json"), 100);
        put(&b.join("AppData/Foo Editor Cache/a.bin"), 2048);
        put(&b.join("ProgramData/Foo Editor/license.dat"), 10);
        put(&b.join("StartMenu/Foo Editor.lnk"), 5);
        put(&b.join("AppData/FooEditorPro/extra.txt"), 7); // nom voisin : à vérifier
        put(&b.join("AppData/Acme/other.txt"), 7); // éditeur : jamais proposé
        put(&b.join("AppData/Autre Programme/x.txt"), 7);
        put(&b.join("ProgramFiles/Foo Editor/foo.exe"), 4096);
        let registry = system.fake_registry();
        let key = format!("{}\\FooEditor", UNINSTALL_ROOTS[0]);
        registry.add(&key, &[("DisplayName", "Foo Editor 2.1 (x64)"), ("Publisher", "Acme"), ("UninstallString", "x")]);
        registry.add(r"HKCU\SOFTWARE\Acme\Foo Editor\Settings", &[("a", "1")]);
        registry.add(r"HKCU\SOFTWARE\Acme\Autre Produit", &[("a", "1")]);
        registry.add(r"HKLM\SOFTWARE\FooEditor", &[("a", "1")]);
        registry.add(r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run", &[("Foo Editor", "x")]);
        let program = Program {
            key,
            name: "Foo Editor 2.1 (x64)".into(),
            publisher: "Acme".into(),
            install_location: b.join("ProgramFiles/Foo Editor").to_string_lossy().into_owned(),
            uninstall_command: "x".into(),
            ..Program::default()
        };
        (system, program)
    }

    fn locations(found: &[Leftover]) -> Vec<String> {
        found.iter().map(|i| i.location.replace('\\', "/")).collect()
    }

    #[test]
    fn finds_leftovers_and_ignores_neighbours() {
        let (system, program) = machine("find");
        let found = scan(&system, &program);
        let locs = locations(&found);
        let has = |part: &str| locs.iter().any(|l| l.ends_with(part));
        assert!(has("AppData/FooEditor"), "{locs:?}");
        assert!(has("AppData/Foo Editor Cache"));
        assert!(has("ProgramData/Foo Editor"));
        assert!(has("StartMenu/Foo Editor.lnk"));
        assert!(has("ProgramFiles/Foo Editor"));
        assert!(has("HKCU/SOFTWARE/Acme/Foo Editor"));
        assert!(has("HKLM/SOFTWARE/FooEditor"));
        assert!(has("Uninstall/FooEditor"));
        // Jamais : dossier de l'éditeur, autres produits, clés Microsoft.
        assert!(!locs.iter().any(|l| l.ends_with("AppData/Acme")));
        assert!(!locs.iter().any(|l| l.contains("Autre")));
        assert!(!has("CurrentVersion/Run"));
        assert!(!has("HKLM/SOFTWARE/Microsoft"));
        let by = |part: &str| found.iter().find(|i| i.location.replace('\\', "/").ends_with(part)).unwrap();
        assert_eq!(by("AppData/FooEditor").confidence, Confidence::High);
        assert_eq!(by("AppData/FooEditorPro").confidence, Confidence::Medium);
        assert_eq!(by("AppData/Foo Editor Cache").confidence, Confidence::Medium);
        assert_eq!(by("ProgramFiles/Foo Editor").size, 4096);
    }

    #[test]
    fn deleting_removes_only_what_was_asked() {
        let (system, program) = machine("delete");
        let found = scan(&system, &program);
        let wanted: Vec<String> = found
            .iter()
            .filter(|i| i.confidence == Confidence::High)
            .map(Leftover::key)
            .collect();
        assert!(wanted.len() >= 5);
        let report = delete(&system, &program, &wanted);
        assert_eq!(report.skipped, vec![], "{:?}", report.skipped);
        assert_eq!(report.deleted.len(), wanted.len());
        let b = &system.base;
        assert!(!b.join("AppData/FooEditor").exists());
        assert!(!b.join("StartMenu/Foo Editor.lnk").exists());
        assert!(!b.join("ProgramFiles/Foo Editor").exists());
        // Le « à vérifier » et les voisins sont intacts.
        assert!(b.join("AppData/FooEditorPro/extra.txt").exists());
        assert!(b.join("AppData/Acme/other.txt").exists());
        assert!(b.join("AppData/Autre Programme/x.txt").exists());
        let reg = system.registry();
        assert!(!reg.exists(r"HKLM\SOFTWARE\FooEditor"));
        assert!(!reg.exists(&program.key));
        assert!(reg.exists(r"HKCU\SOFTWARE\Acme\Autre Produit"));
        assert!(reg.exists(r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run"));
        // Sauvegarde écrite avant suppression.
        let backup = report.backup.expect("sauvegarde");
        let files = fs::read_dir(&backup).unwrap().count();
        assert!(files >= 2, "{files}");
    }

    #[test]
    fn requests_outside_the_scan_are_refused() {
        let (system, program) = machine("refuse");
        let b = system.base.to_string_lossy().into_owned();
        let report = delete(
            &system,
            &program,
            &[
                format!("file:{b}/AppData/Acme"),
                format!("file:{b}/AppData"),
                format!("file:{b}/AppData/Autre Programme"),
                "file:/etc".into(),
                "reg:HKLM\\SOFTWARE\\Microsoft".into(),
                "reg:HKLM\\SOFTWARE".into(),
                format!("file:{b}/AppData/FooEditor/../Acme"),
            ],
        );
        assert!(report.deleted.is_empty(), "{:?}", report.deleted);
        assert_eq!(report.skipped.len(), 7);
        assert!(system.base.join("AppData/Acme/other.txt").exists());
        assert!(system.base.join("AppData/Autre Programme/x.txt").exists());
    }

    #[test]
    fn short_or_generic_names_match_nothing_fuzzy() {
        let system = FakeSystem::new(temp_base("generic"));
        put(&system.base.join("AppData/Java/x"), 1);
        put(&system.base.join("AppData/Go Tools/x"), 1);
        put(&system.base.join("AppData/Microsoft/x"), 1);
        let ghost = |name: &str| Program { name: name.into(), ..Program::default() };
        assert!(scan(&system, &ghost("Go")).is_empty());
        assert!(scan(&system, &ghost("Microsoft Edge")).is_empty());
        // Nom exact d'un dossier générique : accepté seulement s'il est le nom complet du programme.
        assert_eq!(scan(&system, &ghost("Java")).len(), 1);
    }

    #[test]
    fn protected_registry_keys_are_never_deletable() {
        assert!(!registry_key_is_deletable(r"HKLM\SOFTWARE"));
        assert!(!registry_key_is_deletable(r"HKCU\SOFTWARE"));
        assert!(!registry_key_is_deletable(r"HKLM\SOFTWARE\Microsoft"));
        assert!(!registry_key_is_deletable(r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Office"));
        assert!(!registry_key_is_deletable(r"HKLM\SOFTWARE\Classes\.txt"));
        assert!(!registry_key_is_deletable(r"HKLM\SYSTEM\CurrentControlSet"));
        assert!(!registry_key_is_deletable(UNINSTALL_ROOTS[0]));
        assert!(registry_key_is_deletable(r"HKCU\SOFTWARE\Acme\Foo Editor"));
        assert!(registry_key_is_deletable(r"HKLM\SOFTWARE\WOW6432Node\Foo"));
        assert!(registry_key_is_deletable(&format!("{}\\Foo", UNINSTALL_ROOTS[1])));
    }

    #[test]
    fn dates_are_formatted() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(20_423), (2025, 12, 1));
    }


    #[test]
    fn the_english_refusals_give_english_reasons() {
        use multitool_core::{with_lang, Lang};
        with_lang(Lang::En, || {
            let (system, program) = machine("refuse-en");
            let b = system.base.to_string_lossy().into_owned();
            let report = delete(&system, &program, &[format!("file:{b}/AppData"), "reg:HKLM\\SOFTWARE".into(), format!("file:{b}/AppData/Autre Programme")]);
            assert!(report.deleted.is_empty(), "{:?}", report.deleted);
            let reasons: Vec<&str> = report.skipped.iter().map(|(_, reason)| reason.as_str()).collect();
            assert_eq!(reasons.len(), 3, "{reasons:?}");
            let accents = "àâäçéèêëîïôöùûüÿœ";
            for reason in &reasons {
                assert!(!reason.chars().any(|c| accents.contains(c)), "texte français restant : {reason}");
            }
            assert!(reasons.iter().any(|r| r.contains("protected location") || r.contains("no longer present")), "{reasons:?}");
            assert_eq!(Kind::Folder.label(), "Folder");
            assert_eq!(Kind::File.label(), "File");
            assert_eq!(Kind::RegistryKey.label(), "Registry key");
        });
    }
}
