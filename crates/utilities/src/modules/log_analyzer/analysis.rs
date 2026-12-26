//! Lecture d'un journal : reconnaissance du type, boucle de lecture bornée, statistiques.

use std::path::Path;

use multitool_core::i18n::tr;
use multitool_core::tf;
use multitool_core::{ProgressUpdate, UtilityError};

use super::reader::Lines;
use super::ssh::{self, SshStats};
use super::web::{self, WebStats};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Web,
    Ssh,
}

/// Ce qui est vrai de toute lecture, quel que soit le type de journal.
pub struct Common {
    /// Lignes lues (vides comprises).
    pub lines: u64,
    pub blank: u64,
    /// Lignes d'un autre programme que `sshd`, ignorées (journal d'authentification).
    pub foreign: u64,
    /// Lignes non vides qui n'ont pas pu être interprétées.
    pub unparsed: u64,
    pub unparsed_examples: Vec<String>,
    /// Lecture arrêtée au nombre maximal de lignes.
    pub truncated: bool,
    /// Nombre maximal de lignes demandé.
    pub limit: u64,
    pub too_long: u64,
    pub compressed: bool,
}

pub enum Analysis {
    Web(Box<WebStats>, Common),
    Ssh(Box<SshStats>, Common),
}

/// Lignes examinées pour reconnaître le type d'un journal.
const SAMPLE: usize = 300;

fn bad(message: impl Into<String>) -> UtilityError {
    UtilityError::InvalidInput(message.into())
}

/// Type d'un journal d'après ses premières lignes : le format qui en reconnaît le plus (au moins 3) l'emporte.
pub fn detect(path: &Path) -> Result<Kind, UtilityError> {
    let mut lines = Lines::open(path).map_err(|e| bad(tf!("Impossible d'ouvrir « {} » : {e}", "Cannot open “{}”: {e}", path.display())))?;
    let (mut web, mut ssh, mut seen) = (0u32, 0u32, 0usize);
    while seen < SAMPLE {
        let Some(line) = lines.next_line().map_err(|e| bad(tf!("Lecture impossible : {e}", "Cannot read: {e}")))? else { break };
        if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        seen += 1;
        if web::parse(line).is_some() {
            web += 1;
        }
        if ssh::is_sshd_line(&String::from_utf8_lossy(line)) {
            ssh += 1;
        }
    }
    match (web, ssh) {
        (w, s) if w >= 3 && w > s => Ok(Kind::Web),
        (w, s) if s >= 3 && s > w => Ok(Kind::Ssh),
        _ => Err(bad(tr(
            "Type de journal non reconnu : ni accès web (Apache, nginx : format « common » ou « combined »), ni SSH (lignes « sshd »). Choisissez le type à la main si vous êtes sûr du format.",
            "Log type not recognised: neither web access (Apache, nginx: “common” or “combined” format) nor SSH (“sshd” lines). Pick the type by hand if you are sure of the format.",
        ))),
    }
}

pub fn analyze(path: &Path, kind: Kind, max_lines: u64, progress: &dyn Fn(ProgressUpdate)) -> Result<Analysis, UtilityError> {
    let mut lines = Lines::open(path).map_err(|e| bad(tf!("Impossible d'ouvrir « {} » : {e}", "Cannot open “{}”: {e}", path.display())))?;
    let mut common = Common { lines: 0, blank: 0, foreign: 0, unparsed: 0, unparsed_examples: Vec::new(), truncated: false, limit: max_lines, too_long: 0, compressed: lines.compressed };
    let mut web_stats = WebStats::new();
    let mut ssh_stats = SshStats::new();
    loop {
        if common.lines > 0 && common.lines.is_multiple_of(50_000) {
            progress(ProgressUpdate::new(lines.fraction(), tf!("{} lignes lues", "{} lines read", common.lines)));
        }
        let Some(line) = lines.next_line().map_err(|e| UtilityError::Failed(tf!("Lecture interrompue : {e}", "Reading interrupted: {e}")))? else { break };
        if common.lines >= max_lines {
            common.truncated = true;
            break;
        }
        common.lines += 1;
        if line.iter().all(u8::is_ascii_whitespace) {
            common.blank += 1;
            continue;
        }
        let recognised = match kind {
            Kind::Web => match web::parse(line) {
                Some(entry) => {
                    web_stats.add(&entry);
                    true
                }
                None => false,
            },
            Kind::Ssh => {
                let text = String::from_utf8_lossy(line);
                match ssh::parse(&text) {
                    Some((when, event)) => {
                        ssh_stats.add(when, &event, &text);
                        true
                    }
                    // Une ligne d'un autre programme (sudo, cron…) : ce n'est pas une erreur dans un journal d'authentification.
                    None => {
                        common.foreign += 1;
                        continue;
                    }
                }
            }
        };
        if !recognised {
            common.unparsed += 1;
            if common.unparsed_examples.len() < 3 {
                common.unparsed_examples.push(String::from_utf8_lossy(line).chars().take(160).collect());
            }
        }
    }
    common.too_long = lines.too_long;
    Ok(match kind {
        Kind::Web => Analysis::Web(Box::new(web_stats), common),
        Kind::Ssh => Analysis::Ssh(Box::new(ssh_stats), common),
    })
}
