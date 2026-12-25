//! « Vérificateur d'intégrité de fichier » : empreintes SHA-256, SHA-1 et MD5, et comparaison avec
//! l'empreinte publiée par le site de téléchargement.

use std::fs::File;
use std::io::Read;
use std::path::Path;

use crate::util::hex;
use multitool_core::i18n::tr;
use multitool_core::tf;
use md5::Md5;
use multitool_core::{
    format_size, Field, Input, Output, ProgressUpdate, Utility, UtilityError, UtilityInfo,
};
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha512};

/// Utilitaire de vérification d'intégrité : calcule les empreintes d'un fichier et les compare à celle attendue.
pub struct FileHash;

impl Utility for FileHash {
    /// Fiche descriptive de l'utilitaire (identifiant `file_hash`, catégorie « Fichiers »).
    fn info(&self) -> UtilityInfo {
        UtilityInfo::new(
            "file_hash",
            tr("Vérificateur d'intégrité de fichier", "File integrity checker"),
            tr("Calcule les empreintes SHA-256, SHA-1 et MD5 d'un fichier et vérifie qu'il correspond à l'empreinte publiée par le site de téléchargement.", "Computes the SHA-256, SHA-1 and MD5 fingerprints of a file and checks that it matches the fingerprint published by the download site."),
            tr("Fichiers", "Files"),
        ).order(40)
    }

    /// Champs du formulaire : fichier à vérifier, empreinte attendue ou fichier de sommes (tous deux facultatifs).
    fn fields(&self) -> Vec<Field> {
        vec![
            Field::file("file", tr("Fichier à vérifier", "File to check")),
            Field::text("expected", tr("Empreinte attendue", "Expected fingerprint"))
                .placeholder(tr("Collez ici l'empreinte indiquée par le site (SHA-512, SHA-256, SHA-1 ou MD5)", "Paste the fingerprint shown by the site here (SHA-512, SHA-256, SHA-1 or MD5)"))
                .optional(),
            Field::file("sums", tr("Ou fichier de sommes de contrôle (SHA256SUMS, *.sha256…)", "Or checksum file (SHA256SUMS, *.sha256…)")).optional(),
        ]
    }

    /// Exécution sans suivi de progression.
    fn run(&self, input: &Input) -> Result<Output, UtilityError> {
        self.run_with_progress(input, &|_| {})
    }

    /// Calcule les empreintes du fichier et, si une empreinte attendue est fournie (champ ou fichier de sommes),
    /// ajoute un verdict IDENTIQUE/DIFFÉRENT. L'empreinte saisie a priorité sur le fichier de sommes.
    /// Erreur `InvalidInput` si le fichier est absent, est un dossier, ou si l'empreinte est invalide.
    fn run_with_progress(
        &self,
        input: &Input,
        progress: &dyn Fn(ProgressUpdate),
    ) -> Result<Output, UtilityError> {
        let path_text = input.string("file");
        let path = Path::new(path_text.trim().trim_matches('"'));
        if path_text.trim().is_empty() {
            return Err(UtilityError::InvalidInput(tr("Choisissez le fichier à vérifier.", "Choose the file to check.").into()));
        }
        let meta = std::fs::metadata(path)
            .map_err(|_| UtilityError::InvalidInput(tr("Fichier introuvable : vérifiez le chemin.", "File not found: check the path.").into()))?;
        if !meta.is_file() {
            return Err(UtilityError::InvalidInput(tr("Ce chemin est un dossier : choisissez un fichier.", "This path is a folder: choose a file.").into()));
        }
        let mut expected = normalize_hash(&input.string("expected"))?;
        let mut from_sums = None;
        let sums_path = input.string("sums");
        if expected.is_none() && !sums_path.trim().is_empty() {
            let text = std::fs::read_to_string(sums_path.trim().trim_matches('"'))
                .map_err(|e| UtilityError::InvalidInput(tf!("Fichier de sommes illisible : {e}", "Unreadable checksum file: {e}")))?;
            let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            match find_in_sums(&text, &name) {
                Some(hash) => {
                    expected = Some(hash);
                    from_sums = Some(name);
                }
                None => {
                    return Err(UtilityError::InvalidInput(tf!(
                        "« {name} » ne figure pas dans le fichier de sommes (les noms doivent correspondre).", "“{name}” is not listed in the checksum file (the names must match)."
                    )))
                }
            }
        }
        let hashes = compute(path, meta.len(), progress)?;

        let mut rows = vec![
            (tr("Fichier", "File"), path.file_name().map_or_else(|| path.display().to_string(), |n| n.to_string_lossy().into_owned())),
            (tr("Taille", "Size"), tf!("{} ({} octets)", "{} ({} bytes)", format_size(meta.len()), meta.len())),
            ("SHA-512", hashes.sha512.clone()),
            ("SHA-256", hashes.sha256.clone()),
            ("SHA-1", hashes.sha1.clone()),
            ("MD5", hashes.md5.clone()),
        ];
        let mut text = String::new();
        if let Some(expected) = expected {
            // L'algorithme à comparer se déduit de la longueur de l'empreinte attendue (en hexadécimal).
            let (name, actual) = match expected.len() {
                128 => ("SHA-512", &hashes.sha512),
                64 => ("SHA-256", &hashes.sha256),
                40 => ("SHA-1", &hashes.sha1),
                _ => ("MD5", &hashes.md5),
            };
            if *actual == expected {
                let source = from_sums.as_ref().map_or(String::new(), |n| tf!(" (ligne « {n} » du fichier de sommes)", " (line “{n}” of the checksum file)"));
                rows.push((tr("Verdict", "Verdict"), tf!("IDENTIQUE : l'empreinte {name} correspond{source}, le fichier est intact.", "IDENTICAL: the {name} fingerprint matches{source}, the file is intact.")));
            } else {
                rows.push((tr("Verdict", "Verdict"), tf!("DIFFÉRENT : l'empreinte {name} ne correspond pas, le fichier est corrompu ou modifié.", "DIFFERENT: the {name} fingerprint does not match, the file is corrupted or has been modified.")));
                text = tr("Ne l'utilisez pas : retéléchargez-le depuis le site officiel. Vérifiez aussi que vous avez bien copié l'empreinte entière.", "Do not use it: download it again from the official site. Also check that you copied the whole fingerprint.").into();
            }
        }
        Ok(Output::table(rows).with_text(text))
    }
}

/// Cherche l'empreinte du fichier `name` dans un fichier de sommes (`hash  nom`, `hash *nom` ou `SHA256 (nom) = hash`).
pub fn find_in_sums(text: &str, name: &str) -> Option<String> {
    // Longueurs hexadécimales de MD5 (32), SHA-1 (40), SHA-256 (64) et SHA-512 (128).
    let is_hash = |s: &str| matches!(s.len(), 32 | 40 | 64 | 128) && s.chars().all(|c| c.is_ascii_hexdigit());
    for line in text.lines().map(str::trim) {
        if let Some((left, right)) = line.split_once(" = ") {
            // Format BSD : SHA256 (fichier) = empreinte
            let file = left.split_once('(').and_then(|(_, r)| r.strip_suffix(')'));
            if file == Some(name) && is_hash(right.trim()) {
                return Some(right.trim().to_lowercase());
            }
        } else if let Some((hash, file)) = line.split_once(char::is_whitespace) {
            // `*` devant le nom = mode binaire de `sha256sum` ; on ne garde que le nom de base (le fichier de sommes peut contenir des chemins).
            let file = file.trim().trim_start_matches('*');
            let file = file.rsplit(['/', '\\']).next().unwrap_or(file);
            if file == name && is_hash(hash) {
                return Some(hash.to_lowercase());
            }
        }
    }
    None
}

/// Minuscules, sans espaces ; 32, 40, 64 ou 128 caractères hexadécimaux. `None` si le champ est vide.
fn normalize_hash(text: &str) -> Result<Option<String>, UtilityError> {
    let cleaned: String = text.chars().filter(|c| !c.is_whitespace() && *c != ':').collect::<String>().to_lowercase();
    if cleaned.is_empty() {
        return Ok(None);
    }
    if matches!(cleaned.len(), 32 | 40 | 64 | 128) && cleaned.chars().all(|c| c.is_ascii_hexdigit()) {
        Ok(Some(cleaned))
    } else {
        Err(UtilityError::InvalidInput(
            tr("Empreinte invalide : elle doit faire 32 (MD5), 40 (SHA-1), 64 (SHA-256) ou 128 (SHA-512) caractères hexadécimaux.", "Invalid fingerprint: it must be 32 (MD5), 40 (SHA-1), 64 (SHA-256) or 128 (SHA-512) hexadecimal characters.").into(),
        ))
    }
}

/// Empreintes hexadécimales (minuscules) d'un même fichier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hashes {
    pub sha512: String,
    pub sha256: String,
    pub sha1: String,
    pub md5: String,
}

/// Les trois empreintes en une seule lecture du fichier.
pub fn compute(path: &Path, size: u64, progress: &dyn Fn(ProgressUpdate)) -> Result<Hashes, UtilityError> {
    let mut file = File::open(path)
        .map_err(|e| UtilityError::Failed(tf!("Impossible d'ouvrir le fichier : {e}", "Cannot open the file: {e}")))?;
    let (mut sha512, mut sha256, mut sha1, mut md5) = (Sha512::new(), Sha256::new(), Sha1::new(), Md5::new());
    let mut buffer = vec![0u8; 1024 * 1024];
    let (mut done, mut last) = (0u64, 0u64);
    loop {
        let read = file
            .read(&mut buffer)
            .map_err(|e| UtilityError::Failed(tf!("Lecture interrompue : {e}", "Read interrupted: {e}")))?;
        if read == 0 {
            break;
        }
        sha512.update(&buffer[..read]);
        sha256.update(&buffer[..read]);
        sha1.update(&buffer[..read]);
        md5.update(&buffer[..read]);
        done += read as u64;
        // Progression signalée seulement tous les 8 Mio lus, pour ne pas inonder l'interface.
        if size > 0 && done - last > 8 * 1024 * 1024 {
            last = done;
            progress(ProgressUpdate::new(
                done as f64 / size as f64,
                tf!("{} lus sur {}", "{} read out of {}", format_size(done), format_size(size)),
            ));
        }
    }
    Ok(Hashes {
        sha512: hex(&sha512.finalize()),
        sha256: hex(&sha256.finalize()),
        sha1: hex(&sha1.finalize()),
        md5: hex(&md5.finalize()),
    })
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
        assert!(h.sha512.starts_with("ddaf35a193617aba"));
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

    #[test]
    fn checksum_files_are_read_in_all_common_formats() {
        let abc = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        let text = format!("{abc}  ./dist/outil.zip\n{} *autre.iso\nSHA256 (bsd.bin) = {abc}\n", "0".repeat(64));
        assert_eq!(find_in_sums(&text, "outil.zip").as_deref(), Some(abc));
        assert_eq!(find_in_sums(&text, "bsd.bin").as_deref(), Some(abc));
        assert_eq!(find_in_sums(&text, "autre.iso").map(|h| h.len()), Some(64));
        assert_eq!(find_in_sums(&text, "absent.txt"), None);
    }

    #[test]
    fn a_checksum_file_verifies_the_chosen_file() {
        let dir = std::env::temp_dir().join(format!("mt-sums-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("abc.txt");
        std::fs::write(&file, b"abc").unwrap();
        let sums = dir.join("SHA256SUMS");
        std::fs::write(&sums, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  abc.txt\n").unwrap();
        let out = FileHash.run(&Input::new().with("file", file.to_string_lossy().as_ref()).with("sums", sums.to_string_lossy().as_ref())).unwrap();
        assert!(out.table.last().unwrap().value.contains("fichier de sommes"));
        std::fs::write(&sums, "00  autre.txt\n").unwrap();
        assert!(FileHash.run(&Input::new().with("file", file.to_string_lossy().as_ref()).with("sums", sums.to_string_lossy().as_ref())).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }


    #[test]
    fn the_english_report_has_english_labels_and_verdicts() {
        use multitool_core::i18n::{with_lang, Lang};
        with_lang(Lang::En, || {
            let abc = temp_file("english", b"abc");
            let path = abc.to_string_lossy().into_owned();
            let run = |expected: &str| FileHash.run(&Input::new().with("file", path.as_str()).with("expected", expected));
            let ok = run("900150983cd24fb0d6963f7d28e17f72").unwrap();
            assert_eq!(ok.table[0].label, "File");
            assert_eq!(ok.table[1].label, "Size");
            assert_eq!(ok.table[1].value, "3 B (3 bytes)");
            let verdict = ok.table.last().unwrap();
            assert_eq!(verdict.label, "Verdict");
            assert!(verdict.value.starts_with("IDENTICAL: the MD5 fingerprint matches"), "{}", verdict.value);
            let bad = run("00000000000000000000000000000000").unwrap();
            assert!(bad.table.last().unwrap().value.starts_with("DIFFERENT"));
            assert!(bad.text.contains("download it again"));
            assert!(run("xyz").unwrap_err().to_string().contains("Invalid fingerprint"));
            let missing = FileHash.run(&Input::new().with("file", "")).unwrap_err().to_string();
            assert!(missing.contains("Choose the file to check"), "{missing}");
            let sums = std::env::temp_dir().join(format!("mt-sums-en-{}", std::process::id()));
            std::fs::write(&sums, "00  other.txt\n").unwrap();
            let unlisted = FileHash.run(&Input::new().with("file", path.as_str()).with("sums", sums.to_string_lossy().as_ref())).unwrap_err().to_string();
            assert!(unlisted.contains("is not listed in the checksum file"), "{unlisted}");
            let _ = std::fs::remove_file(&sums);
            let fields = FileHash.fields();
            assert_eq!(fields[0].label, "File to check");
        });
    }
}
