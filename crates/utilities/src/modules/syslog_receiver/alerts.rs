//! Règles d'alerte du récepteur syslog (mêmes critères que le filtre d'affichage) et enregistrement des messages
//! dans des fichiers journaux qui tournent quand ils atteignent une taille donnée.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use super::Filter;

use multitool_core::tf;

/// Nombre maximal de règles.
pub const MAX_RULES: usize = 20;
/// Nombre de fichiers conservés après rotation (`syslog.1.log` à `syslog.5.log`).
pub const KEEP: usize = 5;

/// Une règle d'alerte : sa saisie et le filtre qu'elle représente.
#[derive(Debug, Clone)]
pub struct Rule {
    pub text: String,
    pub filter: Filter,
}

/// Lit une règle par ligne (lignes vides et commentaires `#` ignorés) ; une règle fausse est citée dans l'erreur.
pub fn parse_rules(text: &str) -> Result<Vec<Rule>, String> {
    let mut rules = Vec::new();
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
        if rules.len() == MAX_RULES {
            return Err(tf!("Trop de règles d'alerte : {MAX_RULES} au plus.", "Too many alert rules: {MAX_RULES} at most."));
        }
        let filter = Filter::parse(line).map_err(|e| tf!("Règle d'alerte « {line} » : {e}", "Alert rule “{line}”: {e}"))?;
        rules.push(Rule { text: line.to_string(), filter });
    }
    Ok(rules)
}

/// Fichier journal courant et ses rotations dans un dossier.
#[derive(Debug)]
pub struct Sink {
    dir: PathBuf,
    max_bytes: u64,
    file: File,
    size: u64,
}

impl Sink {
    /// Chemin du fichier courant (`rank` = 0) ou d'une rotation (`syslog.1.log`…).
    fn path(dir: &Path, rank: usize) -> PathBuf {
        dir.join(if rank == 0 { "syslog.log".to_string() } else { format!("syslog.{rank}.log") })
    }

    /// Ouvre (en ajout) le fichier courant dans `dir`, créé au besoin.
    pub fn open(dir: &Path, max_bytes: u64) -> Result<Sink, String> {
        fs::create_dir_all(dir).map_err(|e| tf!("Dossier des journaux « {} » inutilisable : {e}", "Log folder “{}” unusable: {e}", dir.display()))?;
        let path = Self::path(dir, 0);
        let file = OpenOptions::new().create(true).append(true).open(&path).map_err(|e| tf!("Impossible d'ouvrir « {} » : {e}", "Cannot open “{}”: {e}", path.display()))?;
        let size = file.metadata().map(|m| m.len()).unwrap_or(0);
        Ok(Sink { dir: dir.to_path_buf(), max_bytes: max_bytes.max(1024), file, size })
    }

    /// Dossier d'enregistrement.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Décale les fichiers (`.4` devient `.5`, … le courant devient `.1`, le plus ancien est supprimé) puis repart d'un fichier vide.
    fn rotate(&mut self) -> Result<(), String> {
        let fail = |e: std::io::Error| tf!("Rotation des journaux impossible : {e}", "Log rotation impossible: {e}");
        let _ = fs::remove_file(Self::path(&self.dir, KEEP));
        for rank in (1..KEEP).rev() {
            let from = Self::path(&self.dir, rank);
            if from.exists() {
                fs::rename(&from, Self::path(&self.dir, rank + 1)).map_err(fail)?;
            }
        }
        fs::rename(Self::path(&self.dir, 0), Self::path(&self.dir, 1)).map_err(fail)?;
        self.file = OpenOptions::new().create(true).append(true).open(Self::path(&self.dir, 0)).map_err(fail)?;
        self.size = 0;
        Ok(())
    }

    /// Ajoute une ligne (`heure source message`), après rotation si le fichier est plein.
    pub fn write_line(&mut self, received: i64, source: &str, raw: &str) -> Result<(), String> {
        let stamp = jiff::Timestamp::from_second(received).map(|t| t.to_string()).unwrap_or_else(|_| received.to_string());
        let message = raw.trim_end().lines().collect::<Vec<_>>().join(" ").replace('\r', " ");
        let line = format!("{stamp} {source} {message}\n");
        if self.size > 0 && self.size + line.len() as u64 > self.max_bytes {
            self.rotate()?;
        }
        self.file.write_all(line.as_bytes()).map_err(|e| tf!("Écriture du journal impossible : {e}", "Cannot write the log: {e}"))?;
        self.size += line.len() as u64;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("multitool-syslog-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn rules_are_read_one_per_line_and_errors_name_the_rule() {
        let rules = parse_rules("# commentaire\n\ngravité:erreur\n  Failed password  \nprogramme:sshd hôte:routeur").unwrap();
        assert_eq!(rules.iter().map(|r| r.text.as_str()).collect::<Vec<_>>(), vec!["gravité:erreur", "Failed password", "programme:sshd hôte:routeur"]);
        assert!(parse_rules("").unwrap().is_empty());
        let error = parse_rules("ok\ngravité:pasunmot").unwrap_err();
        assert!(error.starts_with("Règle d'alerte « gravité:pasunmot » : Gravité inconnue"), "{error}");
        let many = (0..=MAX_RULES).map(|i| format!("mot{i}")).collect::<Vec<_>>().join("\n");
        assert!(parse_rules(&many).unwrap_err().contains("20 au plus"));
    }

    #[test]
    fn lines_are_written_with_a_date_and_files_rotate_when_full() {
        let dir = temp_dir("rotate");
        let mut sink = Sink::open(&dir.join("sous/dossier"), 1024).unwrap();
        let dir = dir.join("sous/dossier");
        sink.write_line(1_766_570_401, "192.168.1.1", "<34>Dec 24 10:00:01 fw su: échec\r\nsuite").unwrap();
        let first = fs::read_to_string(dir.join("syslog.log")).unwrap();
        assert_eq!(first, "2025-12-24T10:00:01Z 192.168.1.1 <34>Dec 24 10:00:01 fw su: échec suite\n");
        // Remplit largement : plusieurs rotations, jamais plus de KEEP fichiers conservés, jamais de ligne coupée.
        for i in 0..200 {
            sink.write_line(1_766_570_402 + i, "10.0.0.1", &format!("message numéro {i:03} {}", "x".repeat(60))).unwrap();
        }
        let mut names: Vec<String> = fs::read_dir(&dir).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        names.sort();
        assert_eq!(names, vec!["syslog.1.log", "syslog.2.log", "syslog.3.log", "syslog.4.log", "syslog.5.log", "syslog.log"]);
        for name in &names {
            let text = fs::read_to_string(dir.join(name)).unwrap();
            assert!(text.len() <= 1024, "{name} : {} octets", text.len());
            assert!(text.lines().all(|l| l.starts_with("2025-12-24T10:") && l.contains(" 10.0.0.1 message numéro ")), "{name}");
        }
        let newest = fs::read_to_string(dir.join("syslog.log")).unwrap();
        assert!(newest.trim_end().ends_with(&format!("message numéro 199 {}", "x".repeat(60))));
        assert_eq!(sink.dir(), dir);
        let _ = fs::remove_dir_all(dir.parent().unwrap().parent().unwrap());
    }

    #[test]
    fn an_existing_file_is_appended_to_and_a_bad_folder_is_explained() {
        let dir = temp_dir("append");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("syslog.log"), "ancienne ligne\n").unwrap();
        let mut sink = Sink::open(&dir, 1 << 20).unwrap();
        sink.write_line(0, "src", "nouveau").unwrap();
        assert_eq!(fs::read_to_string(dir.join("syslog.log")).unwrap(), "ancienne ligne\n1970-01-01T00:00:00Z src nouveau\n");
        let blocker = dir.join("un-fichier");
        fs::write(&blocker, "x").unwrap();
        let error = Sink::open(&blocker.join("dossier"), 1 << 20).unwrap_err();
        assert!(error.starts_with("Dossier des journaux"), "{error}");
        let _ = fs::remove_dir_all(&dir);
    }
}
