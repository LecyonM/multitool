//! Le vrai système : registre Windows (via `winreg`), dossiers de l'utilisateur et désinstalleurs.

use std::collections::BTreeMap;
use std::env;
use std::io::ErrorKind;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use winreg::enums::{
    HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_ALL_ACCESS, KEY_READ, KEY_WOW64_64KEY,
};
use winreg::RegKey;

use super::{RegistryApi, System};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

pub struct WindowsSystem;

/// `HKLM\SOFTWARE\X` → (ruche, `SOFTWARE\X`).
fn split_hive(path: &str) -> Option<(RegKey, &str)> {
    let (hive, rest) = path.split_once('\\')?;
    let root = match hive.to_ascii_uppercase().as_str() {
        "HKLM" => HKEY_LOCAL_MACHINE,
        "HKCU" => HKEY_CURRENT_USER,
        _ => return None,
    };
    Some((RegKey::predef(root), rest))
}

struct WindowsRegistry;

impl RegistryApi for WindowsRegistry {
    fn subkeys(&self, path: &str) -> Vec<String> {
        let Some((root, sub)) = split_hive(path) else {
            return Vec::new();
        };
        match root.open_subkey_with_flags(sub, KEY_READ | KEY_WOW64_64KEY) {
            Ok(key) => key.enum_keys().filter_map(Result::ok).collect(),
            Err(_) => Vec::new(),
        }
    }

    fn values(&self, path: &str) -> BTreeMap<String, String> {
        let mut result = BTreeMap::new();
        let Some((root, sub)) = split_hive(path) else {
            return result;
        };
        let Ok(key) = root.open_subkey_with_flags(sub, KEY_READ | KEY_WOW64_64KEY) else {
            return result;
        };
        let names: Vec<String> = key
            .enum_values()
            .filter_map(Result::ok)
            .map(|(name, _)| name)
            .collect();
        for name in names {
            if let Ok(text) = key.get_value::<String, _>(&name) {
                result.insert(name, text);
            } else if let Ok(number) = key.get_value::<u32, _>(&name) {
                result.insert(name, number.to_string());
            }
        }
        result
    }

    fn exists(&self, path: &str) -> bool {
        split_hive(path)
            .is_some_and(|(root, sub)| root.open_subkey_with_flags(sub, KEY_READ | KEY_WOW64_64KEY).is_ok())
    }

    fn delete_tree(&self, path: &str) -> Result<(), String> {
        let (root, sub) = split_hive(path).ok_or("chemin de registre non pris en charge")?;
        let (parent, leaf) = sub.rsplit_once('\\').ok_or("clé trop proche de la racine")?;
        let parent_key = root
            .open_subkey_with_flags(parent, KEY_ALL_ACCESS | KEY_WOW64_64KEY)
            .map_err(describe)?;
        parent_key.delete_subkey_all(leaf).map_err(describe)
    }

    fn export(&self, path: &str, file: &Path) -> Result<(), String> {
        let output = Command::new("reg")
            .arg("export")
            .arg(path)
            .arg(file)
            .arg("/y")
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| format!("reg.exe introuvable : {e}"))?;
        if output.status.success() {
            Ok(())
        } else {
            Err(String::from_utf8_lossy(&output.stderr).trim().to_string())
        }
    }
}

fn describe(error: std::io::Error) -> String {
    if error.kind() == ErrorKind::PermissionDenied {
        "accès refusé (relancez Multitool en tant qu'administrateur pour supprimer cette clé)".into()
    } else {
        error.to_string()
    }
}

impl System for WindowsSystem {
    fn registry(&self) -> &dyn RegistryApi {
        &WindowsRegistry
    }

    fn file_roots(&self) -> Vec<PathBuf> {
        let var = |name: &str| env::var_os(name).map(PathBuf::from);
        let mut roots: Vec<PathBuf> = Vec::new();
        let mut add = |path: Option<PathBuf>| {
            if let Some(path) = path.filter(|p| p.is_dir()) {
                if !roots.iter().any(|r| r == &path) {
                    roots.push(path);
                }
            }
        };
        for name in ["ProgramFiles", "ProgramFiles(x86)", "ProgramW6432", "ProgramData", "APPDATA", "LOCALAPPDATA"] {
            add(var(name));
        }
        let local = var("LOCALAPPDATA");
        add(local.as_ref().map(|p| p.join("Programs")));
        add(local.as_ref().map(|p| p.join("Temp")));
        add(var("USERPROFILE").map(|p| p.join("AppData").join("LocalLow")));
        for (base, tail) in [
            ("APPDATA", r"Microsoft\Windows\Start Menu\Programs"),
            ("ProgramData", r"Microsoft\Windows\Start Menu\Programs"),
        ] {
            add(var(base).map(|p| p.join(tail)));
        }
        add(var("USERPROFILE").map(|p| p.join("Desktop")));
        add(var("PUBLIC").map(|p| p.join("Desktop")));
        roots
    }

    fn backup_dir(&self) -> PathBuf {
        env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(env::temp_dir)
            .join("Multitool")
            .join("Sauvegardes du registre")
    }

    fn run_uninstaller(&self, command: &str) -> Result<String, String> {
        // Un paquet MSI s'enregistre avec « /I » (modifier) : « /X » est la vraie désinstallation.
        let command = if command.to_ascii_lowercase().contains("msiexec") {
            command.replace("/I{", "/X{").replace("/i{", "/X{")
        } else {
            command.to_string()
        };
        // `start /wait` passe par le shell de Windows : l'élévation (fenêtre UAC) éventuellement
        // demandée par le désinstalleur fonctionne, et on attend sa fin.
        let status = Command::new("cmd")
            .raw_arg(format!("/C start \"\" /wait {command}"))
            .creation_flags(CREATE_NO_WINDOW)
            .status()
            .map_err(|e| format!("impossible de lancer le désinstalleur : {e}"))?;
        match status.code() {
            Some(0) => Ok("Le désinstalleur du programme s'est terminé (code 0).".into()),
            Some(code) => Ok(format!(
                "Le désinstalleur du programme s'est terminé avec le code {code} (annulé ou échec : les restes ci-dessous sont peut-être encore utilisés)."
            )),
            None => Ok("Le désinstalleur du programme s'est terminé.".into()),
        }
    }
}
