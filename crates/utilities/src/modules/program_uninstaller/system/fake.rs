//! Faux système pour les tests : un « registre » en mémoire (ou dans un fichier JSON) et des
//! dossiers dans un répertoire temporaire. Ne touche jamais au vrai système.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use super::{RegistryApi, System};

fn same(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}

/// Registre factice : chemin de clé → valeurs. Les sous-clés se déduisent des chemins.
#[derive(Default)]
pub struct FakeRegistry {
    keys: Mutex<BTreeMap<String, BTreeMap<String, String>>>,
    /// Si présent, l'état est relu et réécrit dans ce fichier à chaque opération.
    file: Option<PathBuf>,
}

impl FakeRegistry {
    #[allow(dead_code)] // utilisé par les tests ; le faux système d'essai garde son registre dans un fichier
    pub fn in_memory() -> Self {
        Self::default()
    }

    #[allow(dead_code)]
    pub fn persisted(file: PathBuf) -> Self {
        Self {
            keys: Mutex::default(),
            file: Some(file),
        }
    }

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
            return Err("clé introuvable".into());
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
    pub base: PathBuf,
    registry: FakeRegistry,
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
        }
    }

    /// Système d'essai partagé avec un autre processus : registre dans `registry.json`.
    #[allow(dead_code)]
    pub fn open(base: PathBuf) -> Self {
        for dir in ["ProgramFiles", "AppData", "ProgramData", "StartMenu"] {
            let _ = fs::create_dir_all(base.join(dir));
        }
        let registry = FakeRegistry::persisted(base.join("registry.json"));
        Self { base, registry }
    }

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
            .ok_or_else(|| format!("commande de test inconnue : {command}"))?;
        let (folder, key) = rest.split_once('|').ok_or("commande de test mal formée")?;
        if !folder.is_empty() {
            let _ = fs::remove_dir_all(folder);
        }
        let _ = self.registry.delete_tree(key);
        Ok("Le désinstalleur du programme s'est terminé (code 0).".into())
    }
}
