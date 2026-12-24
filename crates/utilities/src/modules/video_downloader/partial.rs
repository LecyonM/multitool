//! Téléchargements interrompus : fichier `.part` et sa fiche `.part.json`, pour reprendre où l'on s'est arrêté.
//!
//! La fiche garde l'adresse, le nom prévu et un « validateur » (`ETag` ou date de dernière modification) :
//! à la reprise, il est renvoyé au serveur dans `If-Range`, qui répond par la suite du fichier seulement si
//! celui-ci n'a pas changé. Sans validateur, une reprise risquerait de coller deux versions différentes : le
//! téléchargement interrompu n'est alors pas conservé.

use std::fs;
use std::path::{Path, PathBuf};

use serde_json::{json, Value};

use super::files;

/// Suffixe de la fiche, à côté du fichier `.part`.
const META_SUFFIX: &str = ".part.json";
const VERSION: u64 = 1;

/// Ce qu'il faut savoir d'un téléchargement interrompu.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Meta {
    pub url: String,
    /// Nom du fichier final (sans dossier).
    pub name: String,
    /// `ETag` fort ou `Last-Modified`, à renvoyer dans `If-Range`.
    pub validator: String,
    /// Taille totale annoncée par le serveur, si elle est connue.
    pub total: Option<u64>,
}

/// Un téléchargement interrompu retrouvé dans le dossier.
#[derive(Debug, Clone)]
pub struct Partial {
    pub target: PathBuf,
    pub part: PathBuf,
    pub meta: Meta,
}

impl Partial {
    /// Prépare le suivi d'un nouveau téléchargement vers `target`.
    pub fn new(target: PathBuf, meta: Meta) -> Self {
        let part = files::part_path(&target);
        Self { target, part, meta }
    }

    fn meta_path(&self) -> PathBuf {
        meta_path(&self.part)
    }

    /// Octets déjà reçus.
    pub fn len(&self) -> u64 {
        fs::metadata(&self.part).map_or(0, |m| m.len())
    }

    /// Écrit la fiche (avant le premier octet reçu : une coupure ne la perd jamais).
    pub fn save(&self) {
        let value = json!({
            "version": VERSION,
            "url": self.meta.url,
            "name": self.meta.name,
            "validator": self.meta.validator,
            "total": self.meta.total,
        });
        let _ = fs::write(self.meta_path(), value.to_string());
    }

    /// Supprime le fichier `.part` et sa fiche.
    pub fn discard(&self) {
        let _ = fs::remove_file(&self.part);
        let _ = fs::remove_file(self.meta_path());
    }

    /// Supprime seulement la fiche (le fichier a été terminé et renommé).
    pub fn finish(&self) {
        let _ = fs::remove_file(self.meta_path());
    }
}

fn meta_path(part: &Path) -> PathBuf {
    let mut name = part.as_os_str().to_os_string();
    name.push(".json");
    PathBuf::from(name)
}

/// Choisit le validateur à renvoyer : un `ETag` fort de préférence, sinon `Last-Modified`.
/// Un `ETag` faible (`W/"…"`) n'est pas admis dans `If-Range`.
pub fn validator(etag: Option<&str>, last_modified: Option<&str>) -> Option<String> {
    let etag = etag.map(str::trim).filter(|e| !e.is_empty() && !e.starts_with("W/"));
    let last_modified = last_modified.map(str::trim).filter(|m| !m.is_empty());
    etag.or(last_modified).map(str::to_string)
}

/// Lit une fiche ; `None` si elle est illisible ou d'une autre version.
fn read(path: &Path) -> Option<Meta> {
    let value: Value = serde_json::from_str(&fs::read_to_string(path).ok()?).ok()?;
    if value.get("version")?.as_u64()? != VERSION {
        return None;
    }
    let text = |key: &str| value.get(key)?.as_str().map(str::to_string);
    Some(Meta {
        url: text("url")?,
        name: text("name")?,
        validator: text("validator")?,
        total: value.get("total").and_then(Value::as_u64),
    })
}

/// Cherche dans `dir` un téléchargement interrompu de `url`. Une fiche sans fichier `.part`, ou un nom
/// qui sortirait du dossier, est ignoré (et la fiche orpheline supprimée).
pub fn find(dir: &Path, url: &str) -> Option<Partial> {
    for entry in fs::read_dir(dir).ok()?.flatten() {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        if !name.ends_with(META_SUFFIX) {
            continue;
        }
        let Some(meta) = read(&path) else { continue };
        if meta.url != url {
            continue;
        }
        let part = dir.join(name.trim_end_matches(".json"));
        let safe = files::sanitize(&meta.name) == meta.name;
        if !safe || !part.is_file() {
            let _ = fs::remove_file(&path);
            continue;
        }
        let target = dir.join(&meta.name);
        if files::part_path(&target) != part {
            continue;
        }
        return Some(Partial { target, part, meta });
    }
    None
}

/// Supprime les téléchargements interrompus de `url` (reprise refusée).
pub fn discard_all(dir: &Path, url: &str) {
    while let Some(partial) = find(dir, url) {
        partial.discard();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("mt-partial-{label}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn meta(url: &str, name: &str) -> Meta {
        Meta { url: url.into(), name: name.into(), validator: "\"abc\"".into(), total: Some(1000) }
    }

    #[test]
    fn a_saved_partial_is_found_again_by_its_address() {
        let dir = dir("find");
        let partial = Partial::new(dir.join("clip.mp4"), meta("http://x/clip.mp4", "clip.mp4"));
        fs::write(&partial.part, b"12345").unwrap();
        partial.save();
        let found = find(&dir, "http://x/clip.mp4").unwrap();
        assert_eq!(found.target, dir.join("clip.mp4"));
        assert_eq!(found.meta, partial.meta);
        assert_eq!(found.len(), 5);
        assert!(find(&dir, "http://x/autre.mp4").is_none());
        found.discard();
        assert!(fs::read_dir(&dir).unwrap().next().is_none());
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn an_orphan_sheet_a_bad_version_or_a_hostile_name_is_never_used() {
        let dir = dir("bad");
        // fiche sans fichier .part : supprimée
        let orphan = Partial::new(dir.join("a.mp4"), meta("http://x/a", "a.mp4"));
        orphan.save();
        assert!(find(&dir, "http://x/a").is_none());
        assert!(!orphan.meta_path().exists());
        // autre version : ignorée
        fs::write(dir.join("b.mp4.part"), b"1").unwrap();
        fs::write(dir.join("b.mp4.part.json"), r#"{"version":9,"url":"http://x/b","name":"b.mp4","validator":"v"}"#).unwrap();
        assert!(find(&dir, "http://x/b").is_none());
        // fiche abîmée : ignorée
        fs::write(dir.join("c.mp4.part"), b"1").unwrap();
        fs::write(dir.join("c.mp4.part.json"), "pas du json").unwrap();
        assert!(find(&dir, "http://x/c").is_none());
        // nom qui sortirait du dossier : refusé
        fs::write(dir.join("d.mp4.part"), b"1").unwrap();
        fs::write(dir.join("d.mp4.part.json"), r#"{"version":1,"url":"http://x/d","name":"../d.mp4","validator":"v"}"#).unwrap();
        assert!(find(&dir, "http://x/d").is_none());
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_strong_etag_is_preferred_and_a_weak_one_is_refused() {
        assert_eq!(validator(Some("\"abc\""), Some("Tue, 01 Jan 2030 00:00:00 GMT")).as_deref(), Some("\"abc\""));
        assert_eq!(validator(Some("W/\"abc\""), Some("Tue, 01 Jan 2030 00:00:00 GMT")).as_deref(), Some("Tue, 01 Jan 2030 00:00:00 GMT"));
        assert_eq!(validator(Some("W/\"abc\""), None), None);
        assert_eq!(validator(None, Some("  ")), None);
        assert_eq!(validator(None, None), None);
    }

    #[test]
    fn discard_all_removes_every_partial_of_the_address() {
        let dir = dir("all");
        for name in ["a.mp4", "a (1).mp4"] {
            let p = Partial::new(dir.join(name), meta("http://x/a", name));
            fs::write(&p.part, b"1").unwrap();
            p.save();
        }
        discard_all(&dir, "http://x/a");
        assert!(fs::read_dir(&dir).unwrap().next().is_none());
        fs::remove_dir_all(&dir).ok();
    }
}
