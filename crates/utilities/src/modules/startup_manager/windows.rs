//! Windows : programmes de la clé `Run` (HKCU, HKLM, HKLM 32 bits) et des dossiers Démarrage.
//! L'état actif / désactivé vit dans `...\Explorer\StartupApproved\<Run|Run32|StartupFolder>` :
//! une valeur binaire de 12 octets dont le premier octet vaut 2 (actif) ou 3 (désactivé), les
//! 8 derniers étant la date de désactivation. C'est exactement ce que lit et écrit le
//! Gestionnaire des tâches de Windows.

use std::env;
use std::fs;
use std::path::PathBuf;

use winreg::enums::{
    HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_SET_VALUE, REG_BINARY,
};
use winreg::{RegKey, RegValue};

use super::{Backend, Entry};

pub struct WindowsStartup;

const RUN: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
const RUN32: &str = r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run";
const APPROVED: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved";

/// Une source d'entrées de démarrage.
#[derive(Clone, Copy)]
struct Source {
    /// Préfixe d'identifiant : `ruche|type`.
    tag: &'static str,
    local_machine: bool,
    /// Clé `Run` (vide pour un dossier).
    run_key: &'static str,
    /// Sous-clé de `StartupApproved`.
    approved: &'static str,
    label: &'static str,
}

const SOURCES: [Source; 5] = [
    Source { tag: "hkcu|run", local_machine: false, run_key: RUN, approved: "Run", label: "Registre (utilisateur)" },
    Source { tag: "hklm|run", local_machine: true, run_key: RUN, approved: "Run", label: "Registre (tous les utilisateurs)" },
    Source { tag: "hklm|run32", local_machine: true, run_key: RUN32, approved: "Run32", label: "Registre (32 bits)" },
    Source { tag: "hkcu|folder", local_machine: false, run_key: "", approved: "StartupFolder", label: "Dossier Démarrage (utilisateur)" },
    Source { tag: "hklm|folder", local_machine: true, run_key: "", approved: "StartupFolder", label: "Dossier Démarrage (tous)" },
];

fn hive(local_machine: bool) -> RegKey {
    RegKey::predef(if local_machine { HKEY_LOCAL_MACHINE } else { HKEY_CURRENT_USER })
}

fn folder(local_machine: bool) -> Option<PathBuf> {
    let base = env::var_os(if local_machine { "ProgramData" } else { "APPDATA" })?;
    Some(PathBuf::from(base).join(r"Microsoft\Windows\Start Menu\Programs\Startup"))
}

/// Premier octet pair (2, 6) = actif ; impair (3, 7) = désactivé. Absent = actif.
fn is_enabled(source: Source, name: &str) -> bool {
    let key = hive(source.local_machine)
        .open_subkey_with_flags(format!(r"{APPROVED}\{}", source.approved), KEY_READ);
    match key.and_then(|k| k.get_raw_value(name)) {
        Ok(value) => value.bytes.first().is_none_or(|b| b % 2 == 0),
        Err(_) => true,
    }
}

fn filetime_now() -> u64 {
    // 100 ns depuis 1601 : 11 644 473 600 s d'écart avec 1970.
    let since_1970 = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos() / 100) as u64;
    since_1970 + 11_644_473_600 * 10_000_000
}

fn write_state(source: Source, name: &str, enabled: bool) -> Result<(), String> {
    let (key, _) = hive(source.local_machine)
        .create_subkey_with_flags(format!(r"{APPROVED}\{}", source.approved), KEY_SET_VALUE | KEY_READ)
        .map_err(describe)?;
    let mut bytes = vec![0u8; 12];
    if enabled {
        bytes[0] = 2;
    } else {
        bytes[0] = 3;
        bytes[4..].copy_from_slice(&filetime_now().to_le_bytes());
    }
    key.set_raw_value(name, &RegValue { bytes: bytes.into(), vtype: REG_BINARY })
        .map_err(describe)
}

fn describe(error: std::io::Error) -> String {
    if error.kind() == std::io::ErrorKind::PermissionDenied {
        "droits administrateur requis (relancez Multitool en tant qu'administrateur)".into()
    } else {
        error.to_string()
    }
}

impl Backend for WindowsStartup {
    fn entries(&self) -> Vec<Entry> {
        let mut entries = Vec::new();
        for source in SOURCES.iter() {
            if !source.run_key.is_empty() {
                let Ok(key) = hive(source.local_machine).open_subkey_with_flags(source.run_key, KEY_READ) else {
                    continue;
                };
                for (name, value) in key.enum_values().flatten() {
                    let command = value.to_string();
                    entries.push(Entry {
                        id: format!("{}|{name}", source.tag),
                        enabled: is_enabled(*source, &name),
                        name,
                        command,
                        origin: source.label.into(),
                    });
                }
            } else if let Some(dir) = folder(source.local_machine) {
                let Ok(read) = fs::read_dir(dir) else { continue };
                for item in read.flatten() {
                    let file = item.file_name().to_string_lossy().into_owned();
                    if file.eq_ignore_ascii_case("desktop.ini") {
                        continue;
                    }
                    entries.push(Entry {
                        id: format!("{}|{file}", source.tag),
                        enabled: is_enabled(*source, &file),
                        name: file.rsplit_once('.').map_or(file.clone(), |(stem, _)| stem.to_string()),
                        command: item.path().display().to_string(),
                        origin: source.label.into(),
                    });
                }
            }
        }
        entries
    }

    fn set_enabled(&self, id: &str, enabled: bool) -> Result<(), String> {
        let mut parts = id.splitn(3, '|');
        let tag = format!("{}|{}", parts.next().unwrap_or(""), parts.next().unwrap_or(""));
        let name = parts.next().filter(|n| !n.is_empty()).ok_or("identifiant invalide")?;
        let source = SOURCES
            .iter()
            .find(|s| s.tag == tag)
            .ok_or("origine inconnue")?;
        write_state(*source, name, enabled)
    }
}
