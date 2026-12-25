//! Windows : programmes de la clé `Run` (HKCU, HKLM, HKLM 32 bits) et des dossiers Démarrage.
//! L'état actif / désactivé vit dans `...\Explorer\StartupApproved\<Run|Run32|StartupFolder>` :
//! une valeur binaire de 12 octets dont le premier octet vaut 2 (actif) ou 3 (désactivé), les
//! 8 derniers étant la date de désactivation. C'est exactement ce que lit et écrit le
//! Gestionnaire des tâches de Windows.

use std::env;
use std::fs;
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::Command;

use multitool_core::i18n::tr;
use multitool_core::tf;
use winreg::enums::{
    HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_SET_VALUE, REG_BINARY,
};
use winreg::{RegKey, RegValue};

use super::boot::{self, BootInfo};
use super::{Backend, Entry};

/// Implémentation Windows de `Backend` : lit et écrit l'état de démarrage via le registre et les dossiers Démarrage.
pub struct WindowsStartup;

/// Clé `Run` (64 bits), commune à HKCU et HKLM.
const RUN: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
/// Clé `Run` des programmes 32 bits sur un Windows 64 bits (redirection `WOW6432Node`).
const RUN32: &str = r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run";
/// Racine des clés `StartupApproved`, où Windows mémorise l'état actif/désactivé de chaque entrée.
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

impl Source {
    /// Libellé de l'emplacement dans la langue choisie (`label` reste la clé française, qu'une constante ne peut pas traduire).
    fn localized_label(&self) -> &'static str {
        match self.label {
            "Registre (utilisateur)" => tr("Registre (utilisateur)", "Registry (user)"),
            "Registre (tous les utilisateurs)" => tr("Registre (tous les utilisateurs)", "Registry (all users)"),
            "Registre (32 bits)" => tr("Registre (32 bits)", "Registry (32-bit)"),
            "Dossier Démarrage (utilisateur)" => tr("Dossier Démarrage (utilisateur)", "Startup folder (user)"),
            "Dossier Démarrage (tous)" => tr("Dossier Démarrage (tous)", "Startup folder (all)"),
            other => other,
        }
    }
}

/// Les cinq emplacements d'où Windows lance des programmes au démarrage.
const SOURCES: [Source; 5] = [
    Source { tag: "hkcu|run", local_machine: false, run_key: RUN, approved: "Run", label: "Registre (utilisateur)" },
    Source { tag: "hklm|run", local_machine: true, run_key: RUN, approved: "Run", label: "Registre (tous les utilisateurs)" },
    Source { tag: "hklm|run32", local_machine: true, run_key: RUN32, approved: "Run32", label: "Registre (32 bits)" },
    Source { tag: "hkcu|folder", local_machine: false, run_key: "", approved: "StartupFolder", label: "Dossier Démarrage (utilisateur)" },
    Source { tag: "hklm|folder", local_machine: true, run_key: "", approved: "StartupFolder", label: "Dossier Démarrage (tous)" },
];

/// Ruche du registre : `HKEY_LOCAL_MACHINE` (tous les utilisateurs) ou `HKEY_CURRENT_USER`.
fn hive(local_machine: bool) -> RegKey {
    RegKey::predef(if local_machine { HKEY_LOCAL_MACHINE } else { HKEY_CURRENT_USER })
}

/// Dossier Démarrage (`ProgramData` ou `APPDATA`) ; `None` si la variable d'environnement est absente.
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

/// Date actuelle au format FILETIME de Windows, inscrite dans `StartupApproved` lors d'une désactivation.
fn filetime_now() -> u64 {
    // 100 ns depuis 1601 : 11 644 473 600 s d'écart avec 1970.
    let since_1970 = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos() / 100) as u64;
    since_1970 + 11_644_473_600 * 10_000_000
}

/// Écrit la valeur binaire `StartupApproved` de 12 octets : premier octet 2 (actif) ou 3 (désactivé, suivi de la date).
/// Crée la clé au besoin ; l'écriture en HKLM exige les droits administrateur (erreur traduite par `describe`).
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

/// Convertit une erreur d'E/S en message français ; `PermissionDenied` devient une invitation à relancer en administrateur.
fn describe(error: std::io::Error) -> String {
    if error.kind() == std::io::ErrorKind::PermissionDenied {
        tr("droits administrateur requis (relancez Multitool en tant qu'administrateur)", "administrator rights required (restart Multitool as administrator)").into()
    } else {
        error.to_string()
    }
}

/// Drapeau Windows `CREATE_NO_WINDOW` : pas de console noire qui clignote quand on lance PowerShell.
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Événements 100 (durée du démarrage) et 101 (programme qui a ralenti le démarrage) du journal de diagnostic de Windows,
/// les 300 derniers, convertis en JSON compact (`boot::parse_boot_events` le relit). Les champs d'un événement viennent de
/// son XML, donc de leurs noms (`Name`, `DegradationTime`, `BootTime`…), pas de leur position.
const BOOT_EVENTS_SCRIPT: &str = "$ErrorActionPreference='Stop'; \
    $events = Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Diagnostics-Performance/Operational'; Id=100,101} -MaxEvents 300; \
    $rows = foreach ($e in $events) { $x = [xml]$e.ToXml(); $d = @{}; foreach ($n in $x.Event.EventData.Data) { $d[$n.Name] = $n.'#text' }; \
      [pscustomobject]@{ Id = $e.Id; Time = $e.TimeCreated.ToUniversalTime().ToString('o'); Data = $d } }; \
    @($rows) | ConvertTo-Json -Depth 4 -Compress";

/// Interroge le journal ; toute erreur (droits, journal absent ou vide, PowerShell introuvable) devient une explication.
fn read_boot_info() -> BootInfo {
    let failure = |note: String| BootInfo { note, ..BootInfo::default() };
    let output = match Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", BOOT_EVENTS_SCRIPT])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    {
        Ok(output) => output,
        Err(error) => return failure(tf!("PowerShell introuvable ({error}).", "PowerShell not found ({error}).")),
    };
    if !output.status.success() {
        let error = String::from_utf8_lossy(&output.stderr);
        let first = error.lines().map(str::trim).find(|l| !l.is_empty()).unwrap_or(tr("Windows n'a pas répondu", "Windows did not answer"));
        return failure(tf!("le journal de diagnostic de Windows est illisible ou vide ({first}). Il demande parfois les droits administrateur.", "the Windows diagnostics log is unreadable or empty ({first}). It sometimes requires administrator rights."));
    }
    boot::parse_boot_events(&String::from_utf8_lossy(&output.stdout)).unwrap_or_else(failure)
}

impl Backend for WindowsStartup {
    /// Relevé du dernier démarrage : voir [`read_boot_info`].
    fn boot_info(&self) -> BootInfo {
        read_boot_info()
    }

    /// Énumère les entrées des cinq sources ; une clé ou un dossier illisible est ignoré, `desktop.ini` aussi.
    /// L'identifiant produit (`ruche|type|nom`) est relu par `set_enabled`.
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
                        origin: source.localized_label().into(),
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
                        origin: source.localized_label().into(),
                    });
                }
            }
        }
        entries
    }

    /// Active ou désactive une entrée d'après son identifiant `ruche|type|nom` (le nom peut contenir `|`, d'où `splitn(3)`).
    /// Erreur si l'identifiant ou l'origine est inconnu, ou si les droits manquent.
    fn set_enabled(&self, id: &str, enabled: bool) -> Result<(), String> {
        let mut parts = id.splitn(3, '|');
        let tag = format!("{}|{}", parts.next().unwrap_or(""), parts.next().unwrap_or(""));
        let name = parts.next().filter(|n| !n.is_empty()).ok_or(tr("identifiant invalide", "invalid identifier"))?;
        let source = SOURCES
            .iter()
            .find(|s| s.tag == tag)
            .ok_or(tr("origine inconnue", "unknown origin"))?;
        write_state(*source, name, enabled)
    }
}
