//! « Vérificateur d'intégrité de fichier » : empreintes SHA-256, SHA-1 et MD5, et comparaison avec
//! l'empreinte publiée par le site de téléchargement.

use std::fs::File;
use std::io::Read;
use std::path::Path;

use md5::Md5;
use multitool_core::{
    format_size, Field, Input, Output, ProgressUpdate, Utility, UtilityError, UtilityInfo,
};
use sha1::Sha1;
use sha2::{Digest, Sha256};

pub struct FileHash;

impl Utility for FileHash {
    fn info(&self) -> UtilityInfo {
        UtilityInfo::new(
            "file_hash",
            "Vérificateur d'intégrité de fichier",
            "Calcule les empreintes SHA-256, SHA-1 et MD5 d'un fichier et vérifie qu'il correspond à l'empreinte publiée par le site de téléchargement.",
            "Fichiers",
        ).order(40)
    }

    fn fields(&self) -> Vec<Field> {
        vec![
            Field::file("file", "Fichier à vérifier"),
            Field::text("expected", "Empreinte attendue")
                .placeholder("Collez ici l'empreinte indiquée par le site (SHA-256, SHA-1 ou MD5)")
                .optional(),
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
        let path_text = input.string("file");
        let path = Path::new(path_text.trim().trim_matches('"'));
        if path_text.trim().is_empty() {
            return Err(UtilityError::InvalidInput("Choisissez le fichier à vérifier.".into()));
        }
        let meta = std::fs::metadata(path)
            .map_err(|_| UtilityError::InvalidInput("Fichier introuvable : vérifiez le chemin.".into()))?;
        if !meta.is_file() {
            return Err(UtilityError::InvalidInput("Ce chemin est un dossier : choisissez un fichier.".into()));
        }
        let expected = normalize_hash(&input.string("expected"))?;
        let hashes = compute(path, meta.len(), progress)?;

        let mut rows = vec![
            ("Fichier", path.file_name().map_or_else(|| path.display().to_string(), |n| n.to_string_lossy().into_owned())),
            ("Taille", format!("{} ({} octets)", format_size(meta.len()), meta.len())),
            ("SHA-256", hashes.sha256.clone()),
            ("SHA-1", hashes.sha1.clone()),
            ("MD5", hashes.md5.clone()),
        ];
        let mut text = String::new();
        if let Some(expected) = expected {
            let (name, actual) = match expected.len() {
                64 => ("SHA-256", &hashes.sha256),
                40 => ("SHA-1", &hashes.sha1),
                _ => ("MD5", &hashes.md5),
            };
            if *actual == expected {
                rows.push(("Verdict", format!("IDENTIQUE : l'empreinte {name} correspond, le fichier est intact.")));
            } else {
                rows.push(("Verdict", format!("DIFFÉRENT : l'empreinte {name} ne correspond pas, le fichier est corrompu ou modifié.")));
                text = "Ne l'utilisez pas : retéléchargez-le depuis le site officiel. Vérifiez aussi que vous avez bien copié l'empreinte entière.".into();
            }
        }
        Ok(Output::table(rows).with_text(text))
    }
}

/// Minuscules, sans espaces ; 32, 40 ou 64 caractères hexadécimaux. `None` si le champ est vide.
fn normalize_hash(text: &str) -> Result<Option<String>, UtilityError> {
    let cleaned: String = text.chars().filter(|c| !c.is_whitespace() && *c != ':').collect::<String>().to_lowercase();
    if cleaned.is_empty() {
        return Ok(None);
    }
    if matches!(cleaned.len(), 32 | 40 | 64) && cleaned.chars().all(|c| c.is_ascii_hexdigit()) {
        Ok(Some(cleaned))
    } else {
        Err(UtilityError::InvalidInput(
            "Empreinte invalide : elle doit faire 32 (MD5), 40 (SHA-1) ou 64 (SHA-256) caractères hexadécimaux.".into(),
        ))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hashes {
    pub sha256: String,
    pub sha1: String,
    pub md5: String,
}

/// Les trois empreintes en une seule lecture du fichier.
pub fn compute(path: &Path, size: u64, progress: &dyn Fn(ProgressUpdate)) -> Result<Hashes, UtilityError> {
    let mut file = File::open(path)
        .map_err(|e| UtilityError::Failed(format!("Impossible d'ouvrir le fichier : {e}")))?;
    let (mut sha256, mut sha1, mut md5) = (Sha256::new(), Sha1::new(), Md5::new());
    let mut buffer = vec![0u8; 1024 * 1024];
    let (mut done, mut last) = (0u64, 0u64);
    loop {
        let read = file
            .read(&mut buffer)
            .map_err(|e| UtilityError::Failed(format!("Lecture interrompue : {e}")))?;
        if read == 0 {
            break;
        }
        sha256.update(&buffer[..read]);
        sha1.update(&buffer[..read]);
        md5.update(&buffer[..read]);
        done += read as u64;
        if size > 0 && done - last > 8 * 1024 * 1024 {
            last = done;
            progress(ProgressUpdate::new(
                done as f64 / size as f64,
                format!("{} lus sur {}", format_size(done), format_size(size)),
            ));
        }
    }
    Ok(Hashes {
        sha256: hex(&sha256.finalize()),
        sha1: hex(&sha1.finalize()),
        md5: hex(&md5.finalize()),
    })
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_file(name: &str, content: &[u8]) -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!("mt-hash-{name}-{}", std::process::id()));
        std::fs::write(&path, content).unwrap();
        path
    }

    #[test]
    fn known_digests_of_abc_and_the_empty_file() {
        let abc = temp_file("abc", b"abc");
        let h = compute(&abc, 3, &|_| {}).unwrap();
        assert_eq!(h.sha256, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        assert_eq!(h.sha1, "a9993e364706816aba3e25717850c26c9cd0d89d");
        assert_eq!(h.md5, "900150983cd24fb0d6963f7d28e17f72");
        let empty = temp_file("empty", b"");
        assert_eq!(compute(&empty, 0, &|_| {}).unwrap().md5, "d41d8cd98f00b204e9800998ecf8427e");
    }

    #[test]
    fn verdicts_and_input_checks() {
        let abc = temp_file("verdict", b"abc");
        let path = abc.to_string_lossy().into_owned();
        let run = |expected: &str| FileHash.run(&Input::new().with("file", path.as_str()).with("expected", expected));
        let ok = run("  900150983CD24FB0D6963F7D28E17F72 ").unwrap();
        assert!(ok.table.last().unwrap().value.starts_with("IDENTIQUE"));
        let sha = run("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad").unwrap();
        assert!(sha.table.last().unwrap().value.contains("SHA-256"));
        let bad = run("00000000000000000000000000000000").unwrap();
        assert!(bad.table.last().unwrap().value.starts_with("DIFFÉRENT"));
        assert!(bad.text.contains("retéléchargez"));
        assert!(run("").unwrap().table.iter().all(|e| e.label != "Verdict"));
        assert!(run("xyz").is_err());
        assert!(FileHash.run(&Input::new().with("file", "")).is_err());
        assert!(FileHash.run(&Input::new().with("file", "/chemin/inexistant")).is_err());
        assert!(FileHash.run(&Input::new().with("file", std::env::temp_dir().to_string_lossy().as_ref())).is_err());
    }
}
