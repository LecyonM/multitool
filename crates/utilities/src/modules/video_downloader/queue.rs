//! File d'attente de liens et journal des vidéos déjà téléchargées.
//!
//! Le journal (`.multitool-downloads.json`, dans le dossier de destination) retient quel lien a donné quel
//! fichier : relancer la même liste après une interruption saute ce qui est terminé et ne reprend que le reste.

use std::fs;
use std::path::{Path, PathBuf};

use serde_json::{json, Value};

/// Nombre maximal de liens par file d'attente.
pub const MAX_LINKS: usize = 50;
/// Nom du journal, dans le dossier de destination.
pub const JOURNAL_NAME: &str = ".multitool-downloads.json";
/// Nombre maximal d'entrées gardées (les plus anciennes sont oubliées).
const MAX_ENTRIES: usize = 2000;

/// Liens saisis : un par ligne, lignes vides et commentaires (`#`) ignorés, doublons retirés.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Links {
    /// Liens distincts, dans l'ordre de saisie.
    pub urls: Vec<String>,
    /// Lignes en double, ignorées.
    pub duplicates: usize,
}

/// Lit la liste de liens saisie (les adresses ne sont pas vérifiées ici).
pub fn parse_links(raw: &str) -> Links {
    let mut links = Links::default();
    for line in raw.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if links.urls.iter().any(|known| known == line) {
            links.duplicates += 1;
        } else {
            links.urls.push(line.to_string());
        }
    }
    links
}

/// Une vidéo déjà téléchargée.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Entry {
    url: String,
    file: String,
    bytes: u64,
}

/// Journal des téléchargements terminés d'un dossier.
pub struct Journal {
    path: PathBuf,
    dir: PathBuf,
    entries: Vec<Entry>,
    changed: bool,
}

impl Journal {
    /// Ouvre le journal du dossier (vide s'il n'existe pas ou s'il est illisible).
    pub fn open(dir: &Path) -> Self {
        let path = dir.join(JOURNAL_NAME);
        let entries = fs::read_to_string(&path)
            .ok()
            .and_then(|text| serde_json::from_str::<Value>(&text).ok())
            .filter(|value| value.get("version").and_then(Value::as_u64) == Some(1))
            .and_then(|value| {
                value.get("entries")?.as_array().map(|list| {
                    list.iter()
                        .filter_map(|item| {
                            Some(Entry {
                                url: item.get("url")?.as_str()?.to_string(),
                                file: item.get("file")?.as_str()?.to_string(),
                                bytes: item.get("bytes")?.as_u64()?,
                            })
                        })
                        .collect()
                })
            })
            .unwrap_or_default();
        Self { path, dir: dir.to_path_buf(), entries, changed: false }
    }

    /// Fichier déjà téléchargé pour ce lien, s'il est toujours là avec la même taille.
    pub fn done(&self, url: &str) -> Option<(PathBuf, u64)> {
        let entry = self.entries.iter().rev().find(|e| e.url == url)?;
        // Un nom du journal ne doit jamais sortir du dossier.
        if entry.file.contains(['/', '\\']) || entry.file.starts_with("..") {
            return None;
        }
        let path = self.dir.join(&entry.file);
        (fs::metadata(&path).ok()?.len() == entry.bytes).then_some((path, entry.bytes))
    }

    /// Note qu'un lien a donné ce fichier (dans le dossier du journal).
    pub fn record(&mut self, url: &str, file: &Path, bytes: u64) {
        let Some(name) = file.file_name().map(|n| n.to_string_lossy().into_owned()) else { return };
        self.entries.retain(|e| e.url != url);
        self.entries.push(Entry { url: url.to_string(), file: name, bytes });
        let excess = self.entries.len().saturating_sub(MAX_ENTRIES);
        self.entries.drain(..excess);
        self.changed = true;
    }

    /// Écrit le journal (fichier temporaire puis renommage). Un échec n'empêche rien : le journal sert seulement à sauter.
    pub fn save(&mut self) {
        if !self.changed {
            return;
        }
        let list: Vec<Value> = self
            .entries
            .iter()
            .map(|e| json!({"url": e.url, "file": e.file, "bytes": e.bytes}))
            .collect();
        let text = json!({"version": 1, "entries": list}).to_string();
        let temp = self.path.with_extension("json.tmp");
        if fs::write(&temp, text).is_ok() && fs::rename(&temp, &self.path).is_ok() {
            self.changed = false;
        } else {
            let _ = fs::remove_file(&temp);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("mt-journal-{label}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn links_are_read_one_per_line_without_blanks_comments_or_duplicates() {
        let links = parse_links("  https://a/1.mp4  \n\n# commentaire\nhttps://a/2.mp4\r\nhttps://a/1.mp4\nhttps://a/1.mp4\n");
        assert_eq!(links.urls, ["https://a/1.mp4", "https://a/2.mp4"]);
        assert_eq!(links.duplicates, 2);
        assert_eq!(parse_links("  \n# rien\n"), Links::default());
    }

    #[test]
    fn a_finished_download_is_remembered_while_the_file_is_intact() {
        let dir = dir("done");
        fs::write(dir.join("a.mp4"), b"12345").unwrap();
        let mut journal = Journal::open(&dir);
        assert!(journal.done("http://x/a").is_none());
        journal.record("http://x/a", &dir.join("a.mp4"), 5);
        journal.save();
        let again = Journal::open(&dir);
        assert_eq!(again.done("http://x/a"), Some((dir.join("a.mp4"), 5)));
        assert!(again.done("http://x/autre").is_none());
        // fichier modifié ou supprimé : le lien n'est plus considéré comme terminé
        fs::write(dir.join("a.mp4"), b"123").unwrap();
        assert!(Journal::open(&dir).done("http://x/a").is_none());
        fs::remove_file(dir.join("a.mp4")).unwrap();
        assert!(Journal::open(&dir).done("http://x/a").is_none());
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_damaged_or_foreign_journal_is_ignored_and_names_cannot_escape() {
        let dir = dir("bad");
        fs::write(dir.join(JOURNAL_NAME), "pas du json").unwrap();
        assert!(Journal::open(&dir).entries.is_empty());
        fs::write(dir.join(JOURNAL_NAME), r#"{"version":7,"entries":[{"url":"u","file":"a","bytes":1}]}"#).unwrap();
        assert!(Journal::open(&dir).entries.is_empty());
        fs::write(dir.join("secret"), b"x").unwrap();
        fs::write(dir.join(JOURNAL_NAME), r#"{"version":1,"entries":[{"url":"u","file":"../secret","bytes":1},{"url":"v","file":"sub/secret","bytes":1}]}"#).unwrap();
        let journal = Journal::open(&dir);
        assert!(journal.done("u").is_none() && journal.done("v").is_none());
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn the_journal_keeps_the_newest_entries_and_writes_only_when_changed() {
        let dir = dir("cap");
        let mut journal = Journal::open(&dir);
        journal.save();
        assert!(!dir.join(JOURNAL_NAME).exists(), "rien à écrire");
        for n in 0..MAX_ENTRIES + 5 {
            journal.record(&format!("http://x/{n}"), Path::new(&format!("{n}.mp4")), 1);
        }
        journal.record("http://x/10", Path::new("10bis.mp4"), 2);
        assert_eq!(journal.entries.len(), MAX_ENTRIES);
        assert!(journal.entries.iter().all(|e| e.url != "http://x/0"));
        assert_eq!(journal.entries.iter().filter(|e| e.url == "http://x/10").count(), 1);
        journal.save();
        assert_eq!(Journal::open(&dir).entries.len(), MAX_ENTRIES);
        fs::remove_dir_all(&dir).ok();
    }
}
