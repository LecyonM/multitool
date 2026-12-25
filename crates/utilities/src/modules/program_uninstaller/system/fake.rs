//! Faux système pour les tests : un « registre » en mémoire (ou dans un fichier JSON) et des
//! dossiers dans un répertoire temporaire. Ne touche jamais au vrai système.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use super::{RegistryApi, System};
use crate::modules::program_uninstaller::usage::Launch;

use multitool_core::i18n::tr;
use multitool_core::tf;

/// Compare deux chemins de registre sans tenir compte de la casse (comme le fait Windows).
fn same(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}

/// Registre factice : chemin de clé → valeurs. Les sous-clés se déduisent des chemins.
#[derive(Default)]
pub struct FakeRegistry {
    /// Chemin complet de la clé → (nom de valeur → donnée). Le `Mutex` permet d'utiliser `&self` via `RegistryApi`.
    keys: Mutex<BTreeMap<String, BTreeMap<String, String>>>,
    /// Si présent, l'état est relu et réécrit dans ce fichier à chaque opération.
    file: Option<PathBuf>,
}

impl FakeRegistry {
    /// Registre vide, uniquement en mémoire : disparaît avec l'objet.
    #[allow(dead_code)] // utilisé par les tests ; le faux système d'essai garde son registre dans un fichier
    pub fn in_memory() -> Self {
        Self::default()
    }

    /// Registre vide dont chaque opération relit puis réécrit `file` (JSON), pour partager l'état avec un autre processus.
    #[allow(dead_code)]
    pub fn persisted(file: PathBuf) -> Self {
        Self {
            keys: Mutex::default(),
            file: Some(file),
        }
    }

    /// Verrouille l'état en le rafraîchissant d'abord depuis le fichier s'il existe ; un fichier absent ou
    /// illisible laisse silencieusement l'état mémoire tel quel.
    fn load(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, BTreeMap<String, String>>> {
        let mut keys = self.keys.lock().unwrap();
        if let Some(file) = &self.file {
            if let Ok(text) = fs::read_to_string(file) {
                if let Ok(parsed) = serde_json::from_str(&text) {
                    *keys = parsed;
                }
            }
        }
        keys
    }

    /// Écrit l'état dans le fichier (s'il y en a un) ; les erreurs d'écriture sont ignorées : c'est un décor de test.
    fn save(&self, keys: &BTreeMap<String, BTreeMap<String, String>>) {
        if let Some(file) = &self.file {
            let _ = fs::write(file, serde_json::to_string_pretty(keys).unwrap_or_default());
        }
    }

    /// Crée la clé (et ses valeurs) ; les clés parentes existent implicitement.
    #[allow(dead_code)]
    pub fn add(&self, path: &str, values: &[(&str, &str)]) {
        let mut keys = self.load();
        let entry = keys.entry(path.to_string()).or_default();
        for (name, value) in values {
            entry.insert((*name).into(), (*value).into());
        }
        self.save(&keys);
    }
}

impl RegistryApi for FakeRegistry {
    fn subkeys(&self, path: &str) -> Vec<String> {
        let keys = self.load();
        let prefix = format!("{path}\\");
        let mut names: Vec<String> = Vec::new();
        for key in keys.keys() {
            if key.len() > prefix.len() && key[..prefix.len()].eq_ignore_ascii_case(&prefix) {
                let name = key[prefix.len()..].split('\\').next().unwrap_or("").to_string();
                if !names.iter().any(|n| same(n, &name)) {
                    names.push(name);
                }
            }
        }
        names
    }

    fn values(&self, path: &str) -> BTreeMap<String, String> {
        let keys = self.load();
        keys.iter()
            .find(|(key, _)| same(key, path))
            .map(|(_, values)| values.clone())
            .unwrap_or_default()
    }

    fn exists(&self, path: &str) -> bool {
        let keys = self.load();
        let prefix = format!("{path}\\");
        keys.keys()
            .any(|key| same(key, path) || (key.len() > prefix.len() && key[..prefix.len()].eq_ignore_ascii_case(&prefix)))
    }

    fn delete_tree(&self, path: &str) -> Result<(), String> {
        let mut keys = self.load();
        let prefix = format!("{path}\\");
        let before = keys.len();
        keys.retain(|key, _| {
            !(same(key, path) || (key.len() > prefix.len() && key[..prefix.len()].eq_ignore_ascii_case(&prefix)))
        });
        if keys.len() == before {
            return Err(tr("clé introuvable", "key not found").into());
        }
        self.save(&keys);
        Ok(())
    }

    fn export(&self, path: &str, file: &Path) -> Result<(), String> {
        let keys = self.load();
        let prefix = format!("{path}\\");
        let mut text = String::from("Windows Registry Editor Version 5.00 (fixture)\n");
        for (key, values) in keys.iter() {
            if same(key, path) || (key.len() > prefix.len() && key[..prefix.len()].eq_ignore_ascii_case(&prefix)) {
                text.push_str(&format!("\n[{key}]\n"));
                for (name, value) in values {
                    text.push_str(&format!("\"{name}\"=\"{value}\"\n"));
                }
            }
        }
        fs::write(file, text).map_err(|e| e.to_string())
    }
}

/// Faux système : tout vit dans `base` (`ProgramFiles`, `AppData`, `ProgramData`, `StartMenu`, `backups`).
pub struct FakeSystem {
    /// Répertoire racine qui contient tous les faux dossiers système.
    pub base: PathBuf,
    registry: FakeRegistry,
    /// Lancements « relevés » (tests) ; `launches.json` dans `base` s'y ajoute (essais avec le vrai processus).
    launches: Mutex<Vec<Launch>>,
}

impl FakeSystem {
    /// Système vide (tests) : registre en mémoire.
    #[allow(dead_code)]
    pub fn new(base: PathBuf) -> Self {
        for dir in ["ProgramFiles", "AppData", "ProgramData", "StartMenu"] {
            let _ = fs::create_dir_all(base.join(dir));
        }
        Self {
            base,
            registry: FakeRegistry::in_memory(),
            launches: Mutex::default(),
        }
    }

    /// Système d'essai partagé avec un autre processus : registre dans `registry.json`.
    #[allow(dead_code)]
    pub fn open(base: PathBuf) -> Self {
        for dir in ["ProgramFiles", "AppData", "ProgramData", "StartMenu"] {
            let _ = fs::create_dir_all(base.join(dir));
        }
        let registry = FakeRegistry::persisted(base.join("registry.json"));
        Self { base, registry, launches: Mutex::default() }
    }

    /// Ajoute un lancement relevé (chemin en minuscules, secondes depuis 1970, nombre de lancements).
    #[allow(dead_code)]
    pub fn add_launch(&self, path: &str, at: i64, count: u32) {
        self.launches.lock().unwrap().push(Launch { path: path.to_lowercase(), at, count });
    }

    /// Fait refuser les points de restauration (comme Windows quand la protection du système est désactivée).
    #[allow(dead_code)]
    pub fn refuse_restore_points(&self) {
        let _ = fs::write(self.base.join("restore_points_refused"), "1");
    }

    /// Descriptions des points de restauration « créés » dans l'ordre.
    #[allow(dead_code)]
    pub fn restore_points(&self) -> Vec<String> {
        fs::read_to_string(self.base.join("restore_points.txt"))
            .map(|text| text.lines().map(str::to_string).collect())
            .unwrap_or_default()
    }

    /// Accès direct au registre factice pour le préparer ou le vérifier dans les tests.
    #[allow(dead_code)]
    pub fn fake_registry(&self) -> &FakeRegistry {
        &self.registry
    }
}

impl System for FakeSystem {
    fn registry(&self) -> &dyn RegistryApi {
        &self.registry
    }

    fn file_roots(&self) -> Vec<PathBuf> {
        ["ProgramFiles", "AppData", "ProgramData", "StartMenu"]
            .iter()
            .map(|name| self.base.join(name))
            .collect()
    }

    fn backup_dir(&self) -> PathBuf {
        self.base.join("backups")
    }

    /// Simule un désinstalleur : la commande `fixture-uninstall <dossier> <clé de registre>` supprime
    /// le dossier d'installation et la clé de désinstallation, mais laisse tout le reste (les « restes »).
    fn run_uninstaller(&self, command: &str) -> Result<String, String> {
        let rest = command
            .strip_prefix("fixture-uninstall ")
            .ok_or_else(|| tf!("commande de test inconnue : {command}", "unknown test command: {command}"))?;
        let (folder, key) = rest.split_once('|').ok_or(tr("commande de test mal formée", "malformed test command"))?;
        if !folder.is_empty() {
            let _ = fs::remove_dir_all(folder);
        }
        let _ = self.registry.delete_tree(key);
        Ok(tr("Le désinstalleur du programme s'est terminé (code 0).", "The program's uninstaller finished (code 0).").into())
    }

    fn last_launches(&self) -> Vec<Launch> {
        let mut all = self.launches.lock().unwrap().clone();
        if let Ok(text) = fs::read_to_string(self.base.join("launches.json")) {
            if let Ok(more) = serde_json::from_str::<Vec<Launch>>(&text) {
                all.extend(more);
            }
        }
        all
    }

    /// Note la description dans `restore_points.txt`, sauf si `restore_points_refused` existe.
    fn create_restore_point(&self, description: &str) -> Result<String, String> {
        if self.base.join("restore_points_refused").exists() {
            return Err(tr("la protection du système est désactivée (simulation)", "system protection is turned off (simulation)").into());
        }
        let mut text = fs::read_to_string(self.base.join("restore_points.txt")).unwrap_or_default();
        text.push_str(description);
        text.push('\n');
        fs::write(self.base.join("restore_points.txt"), text).map_err(|e| e.to_string())?;
        Ok(tf!("Point de restauration « {description} » créé.", "Restore point “{description}” created."))
    }
}
