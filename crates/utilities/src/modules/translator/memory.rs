//! Mémoire de traduction locale : chaque phrase déjà traduite est gardée dans un fichier `translation_memory.json`
//! (dossier de données de l'application) et reprise telle quelle la prochaine fois, sans interroger le service.
//! C'est aussi ce qui permet de **reprendre** une traduction interrompue (limite quotidienne atteinte, coupure réseau) :
//! les phrases déjà faites ne sont pas redemandées.
//!
//! Le fichier contient les textes traduits en clair, sur ce poste seulement. Il est plafonné à 20 000 phrases
//! (les plus anciennes sont oubliées en premier) et s'écrit de façon atomique.

use std::collections::{HashMap, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};

use multitool_core::tf;
use serde::{Deserialize, Serialize};

pub const FILE_NAME: &str = "translation_memory.json";
/// Nombre maximal de phrases conservées.
pub const MAX_ENTRIES: usize = 20_000;

#[derive(Serialize, Deserialize)]
struct FileFormat {
    version: u32,
    /// `[langue d'origine, langue cible, phrase, traduction]`, de la plus ancienne à la plus récente.
    entries: Vec<[String; 4]>,
}

pub struct Memory {
    file: Option<PathBuf>,
    map: HashMap<String, String>,
    /// Clés dans l'ordre d'ajout, pour oublier les plus anciennes.
    order: VecDeque<String>,
    unsaved: usize,
}

fn key(from: &str, to: &str, source: &str) -> String {
    format!("{from}\u{1f}{to}\u{1f}{source}")
}

/// Dossier des données : `%LOCALAPPDATA%\Multitool`, `~/Library/Application Support/Multitool` ou
/// `$XDG_DATA_HOME/multitool` (`~/.local/share/multitool`). La variable `MULTITOOL_TM_DIR` le remplace (essais) ;
/// `MULTITOOL_DATA_DIR` (donnée par l'application en mode portable, dossier à côté du programme) aussi, en second.
pub fn default_dir() -> PathBuf {
    default_dir_from(&|name| std::env::var_os(name).filter(|v| !v.is_empty()).map(PathBuf::from))
}

/// Même choix, avec une fonction qui lit les variables d'environnement (pour l'essayer sans toucher à l'environnement).
fn default_dir_from(var: &dyn Fn(&str) -> Option<PathBuf>) -> PathBuf {
    if let Some(dir) = var("MULTITOOL_TM_DIR") {
        return dir;
    }
    if let Some(dir) = var("MULTITOOL_DATA_DIR") {
        return dir;
    }
    let found = if cfg!(windows) {
        var("LOCALAPPDATA").map(|p| p.join("Multitool"))
    } else if cfg!(target_os = "macos") {
        var("HOME").map(|p| p.join("Library").join("Application Support").join("Multitool"))
    } else {
        var("XDG_DATA_HOME").or_else(|| var("HOME").map(|p| p.join(".local").join("share"))).map(|p| p.join("multitool"))
    };
    found.unwrap_or_else(|| std::env::temp_dir().join("Multitool"))
}

impl Memory {
    /// Mémoire vide qui ne s'écrit nulle part.
    pub fn in_memory() -> Self {
        Memory { file: None, map: HashMap::new(), order: VecDeque::new(), unsaved: 0 }
    }

    /// Ouvre la mémoire du dossier `dir`. Un fichier illisible est mis de côté (`.corrupt`) plutôt qu'écrasé.
    pub fn open(dir: &Path) -> Self {
        let file = dir.join(FILE_NAME);
        let mut memory = Memory { file: Some(file.clone()), ..Memory::in_memory() };
        let Ok(text) = fs::read_to_string(&file) else { return memory };
        match serde_json::from_str::<FileFormat>(&text) {
            Ok(parsed) if parsed.version == 1 => {
                for [from, to, source, target] in parsed.entries {
                    memory.insert(&from, &to, &source, &target);
                }
                memory.unsaved = 0;
            }
            _ => {
                let mut aside = file.clone().into_os_string();
                aside.push(".corrupt");
                let _ = fs::rename(&file, PathBuf::from(aside));
            }
        }
        memory
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    #[allow(dead_code)]
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    pub fn path(&self) -> Option<&Path> {
        self.file.as_deref()
    }

    /// Phrases ajoutées depuis le dernier enregistrement.
    pub fn unsaved(&self) -> usize {
        self.unsaved
    }

    pub fn get(&self, from: &str, to: &str, source: &str) -> Option<&str> {
        self.map.get(&key(from, to, source)).map(String::as_str)
    }

    pub fn put(&mut self, from: &str, to: &str, source: &str, target: &str) {
        self.insert(from, to, source, target);
        self.unsaved += 1;
    }

    fn insert(&mut self, from: &str, to: &str, source: &str, target: &str) {
        let key = key(from, to, source);
        if self.map.insert(key.clone(), target.to_string()).is_some() {
            self.order.retain(|k| *k != key);
        }
        self.order.push_back(key);
        while self.order.len() > MAX_ENTRIES {
            if let Some(oldest) = self.order.pop_front() {
                self.map.remove(&oldest);
            }
        }
    }

    /// Oublie tout (le fichier est vidé à l'enregistrement suivant).
    pub fn clear(&mut self) {
        self.map.clear();
        self.order.clear();
        self.unsaved += 1;
    }

    /// Écrit le fichier (temporaire puis renommage). Sans fichier (mémoire volatile), ne fait rien.
    pub fn save(&mut self) -> Result<(), String> {
        let Some(file) = self.file.clone() else { return Ok(()) };
        if self.unsaved == 0 && file.exists() {
            return Ok(());
        }
        let entries: Vec<[String; 4]> = self
            .order
            .iter()
            .filter_map(|k| {
                let target = self.map.get(k)?;
                let mut parts = k.splitn(3, '\u{1f}');
                Some([parts.next()?.to_string(), parts.next()?.to_string(), parts.next()?.to_string(), target.clone()])
            })
            .collect();
        let body = serde_json::to_string(&FileFormat { version: 1, entries }).map_err(|e| e.to_string())?;
        if let Some(parent) = file.parent() {
            fs::create_dir_all(parent).map_err(|e| tf!("dossier de la mémoire de traduction : {e}", "translation memory folder: {e}"))?;
        }
        let mut temp = file.clone().into_os_string();
        temp.push(".tmp");
        let temp = PathBuf::from(temp);
        fs::write(&temp, body).and_then(|_| fs::rename(&temp, &file)).map_err(|e| tf!("mémoire de traduction : {e}", "translation memory: {e}"))?;
        self.unsaved = 0;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("mt-tm-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn phrases_are_remembered_per_language_pair_and_survive_a_restart() {
        let dir = scratch("roundtrip");
        let mut memory = Memory::open(&dir);
        assert!(memory.is_empty());
        memory.put("fr", "en", "Bonjour", "Hello");
        memory.put("fr", "de", "Bonjour", "Guten Tag");
        memory.put("auto", "en", "Bonjour", "Good morning");
        assert_eq!(memory.get("fr", "en", "Bonjour"), Some("Hello"));
        assert_eq!(memory.get("fr", "de", "Bonjour"), Some("Guten Tag"));
        assert_eq!(memory.get("auto", "en", "Bonjour"), Some("Good morning"));
        assert_eq!(memory.get("fr", "es", "Bonjour"), None);
        assert_eq!(memory.unsaved(), 3);
        memory.save().unwrap();
        assert_eq!(memory.unsaved(), 0);
        let reopened = Memory::open(&dir);
        assert_eq!(reopened.len(), 3);
        assert_eq!(reopened.get("fr", "de", "Bonjour"), Some("Guten Tag"));
        // une phrase avec des caractères spéciaux et des sauts de ligne internes
        let mut memory = Memory::open(&dir);
        memory.put("fr", "ja", "Café \"noir\" \\ 漢字\nligne 2\u{1f}fin", "珈琲");
        memory.save().unwrap();
        assert_eq!(Memory::open(&dir).get("fr", "ja", "Café \"noir\" \\ 漢字\nligne 2\u{1f}fin"), Some("珈琲"));
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_phrase_translated_again_replaces_the_old_one_and_becomes_the_newest() {
        let mut memory = Memory::in_memory();
        memory.put("fr", "en", "a", "1");
        memory.put("fr", "en", "b", "2");
        memory.put("fr", "en", "a", "3");
        assert_eq!(memory.len(), 2);
        assert_eq!(memory.get("fr", "en", "a"), Some("3"));
        assert_eq!(memory.order.front().map(String::as_str), Some(key("fr", "en", "b").as_str()));
    }

    #[test]
    fn the_oldest_phrases_are_forgotten_past_the_cap() {
        let mut memory = Memory::in_memory();
        for i in 0..MAX_ENTRIES + 5 {
            memory.put("fr", "en", &format!("phrase {i}"), "x");
        }
        assert_eq!(memory.len(), MAX_ENTRIES);
        assert_eq!(memory.get("fr", "en", "phrase 0"), None);
        assert_eq!(memory.get("fr", "en", "phrase 4"), None);
        assert_eq!(memory.get("fr", "en", "phrase 5"), Some("x"));
        assert!(memory.get("fr", "en", &format!("phrase {}", MAX_ENTRIES + 4)).is_some());
    }

    #[test]
    fn a_corrupt_file_is_kept_aside_not_overwritten() {
        let dir = scratch("corrupt");
        fs::write(dir.join(FILE_NAME), "{ pas du json").unwrap();
        let mut memory = Memory::open(&dir);
        assert!(memory.is_empty());
        assert!(!dir.join(FILE_NAME).exists());
        assert_eq!(fs::read_to_string(dir.join(format!("{FILE_NAME}.corrupt"))).unwrap(), "{ pas du json");
        memory.put("fr", "en", "a", "b");
        memory.save().unwrap();
        assert_eq!(Memory::open(&dir).len(), 1);
        // une version inconnue est traitée de la même façon
        fs::write(dir.join(FILE_NAME), r#"{"version":9,"entries":[]}"#).unwrap();
        assert!(Memory::open(&dir).is_empty());
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn clearing_empties_the_file_at_the_next_save() {
        let dir = scratch("clear");
        let mut memory = Memory::open(&dir);
        memory.put("fr", "en", "a", "b");
        memory.save().unwrap();
        let mut memory = Memory::open(&dir);
        memory.clear();
        assert!(memory.is_empty());
        memory.save().unwrap();
        assert!(Memory::open(&dir).is_empty());
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_volatile_memory_never_writes_and_saving_nothing_is_free() {
        let mut memory = Memory::in_memory();
        memory.put("fr", "en", "a", "b");
        memory.save().unwrap();
        assert!(memory.path().is_none());
        let dir = scratch("nothing");
        let mut memory = Memory::open(&dir);
        memory.save().unwrap(); // rien à écrire, mais le fichier est créé une première fois
        assert!(dir.join(FILE_NAME).exists());
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn the_portable_folder_wins_over_the_profile_but_not_over_the_test_override() {
        let env = |pairs: &'static [(&'static str, &'static str)]| {
            move |name: &str| pairs.iter().find(|(k, _)| *k == name).map(|(_, v)| PathBuf::from(v))
        };
        let profile: &[(&str, &str)] = &[("LOCALAPPDATA", "/profil"), ("HOME", "/home/eliot"), ("XDG_DATA_HOME", "/profil")];
        let portable: &[(&str, &str)] =
            &[("LOCALAPPDATA", "/profil"), ("HOME", "/home/eliot"), ("XDG_DATA_HOME", "/profil"), ("MULTITOOL_DATA_DIR", "/cle/Multitool-data")];
        let both: &[(&str, &str)] = &[("MULTITOOL_DATA_DIR", "/cle/Multitool-data"), ("MULTITOOL_TM_DIR", "/essai")];
        assert!(default_dir_from(&env(profile)).starts_with("/profil") || default_dir_from(&env(profile)).starts_with("/home/eliot"));
        assert_eq!(default_dir_from(&env(portable)), PathBuf::from("/cle/Multitool-data"));
        assert_eq!(default_dir_from(&env(both)), PathBuf::from("/essai"));
        // Sans aucune variable : dossier temporaire plutôt qu'un échec.
        assert_eq!(default_dir_from(&|_| None), std::env::temp_dir().join("Multitool"));
    }

    #[test]
    fn the_data_folder_follows_the_platform_and_the_override() {
        // Sans variable de remplacement, le dossier se termine par le nom de l'application.
        let default = default_dir();
        let name = default.file_name().unwrap().to_string_lossy().to_lowercase();
        assert!(name == "multitool" || std::env::var_os("MULTITOOL_TM_DIR").is_some(), "{default:?}");
    }
}
