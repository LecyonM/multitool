//! Le vrai système : registre Windows (via `winreg`), dossiers de l'utilisateur et désinstalleurs.

use std::collections::BTreeMap;
use std::env;
use std::io::ErrorKind;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use multitool_core::i18n::tr;
use multitool_core::tf;
use winreg::enums::{
    HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_ALL_ACCESS, KEY_READ, KEY_WOW64_64KEY,
};
use winreg::RegKey;

use super::{RegistryApi, System};
use crate::modules::program_uninstaller::usage::{self, Launch};

/// Drapeau Windows `CREATE_NO_WINDOW` : évite qu'une console noire clignote quand on lance `reg.exe` ou `cmd`.
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Implémentation de [`System`] sur le vrai Windows (registre, variables d'environnement, `cmd`).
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

/// Accès au registre Windows via `winreg`. Toutes les lectures sont faites en vue 64 bits.
struct WindowsRegistry;

impl RegistryApi for WindowsRegistry {
    /// Noms des sous-clés de `path` ; liste vide si la clé n'existe pas, est illisible ou si la ruche n'est pas gérée.
    fn subkeys(&self, path: &str) -> Vec<String> {
        let Some((root, sub)) = split_hive(path) else {
            return Vec::new();
        };
        match root.open_subkey_with_flags(sub, KEY_READ | KEY_WOW64_64KEY) {
            Ok(key) => key.enum_keys().filter_map(Result::ok).collect(),
            Err(_) => Vec::new(),
        }
    }

    /// Valeurs de la clé sous forme de texte : les chaînes telles quelles, les entiers 32 bits convertis ;
    /// les autres types (binaire, multi-chaîne…) sont ignorés. Vide si la clé est inaccessible.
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

    /// Vrai si la clé peut être ouverte en lecture.
    fn exists(&self, path: &str) -> bool {
        split_hive(path)
            .is_some_and(|(root, sub)| root.open_subkey_with_flags(sub, KEY_READ | KEY_WOW64_64KEY).is_ok())
    }

    /// Supprime la clé et tout son contenu. Refuse une clé directement sous la ruche (pas de `\`) par sécurité ;
    /// les erreurs sont traduites en français par [`describe`].
    fn delete_tree(&self, path: &str) -> Result<(), String> {
        let (root, sub) = split_hive(path).ok_or(tr("chemin de registre non pris en charge", "registry path not supported"))?;
        let (parent, leaf) = sub.rsplit_once('\\').ok_or(tr("clé trop proche de la racine", "key too close to the root"))?;
        let parent_key = root
            .open_subkey_with_flags(parent, KEY_ALL_ACCESS | KEY_WOW64_64KEY)
            .map_err(describe)?;
        parent_key.delete_subkey_all(leaf).map_err(describe)
    }

    /// Sauvegarde la clé dans un fichier `.reg` via `reg export` (écrase le fichier existant grâce à `/y`).
    /// En cas d'échec, renvoie le message d'erreur de `reg.exe`.
    fn export(&self, path: &str, file: &Path) -> Result<(), String> {
        let output = Command::new("reg")
            .arg("export")
            .arg(path)
            .arg(file)
            .arg("/y")
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| tf!("reg.exe introuvable : {e}", "reg.exe not found: {e}"))?;
        if output.status.success() {
            Ok(())
        } else {
            Err(String::from_utf8_lossy(&output.stderr).trim().to_string())
        }
    }
}

/// Racine d'UserAssist : une sous-clé par catégorie (exécutables, raccourcis…), chacune avec une sous-clé `Count`.
const USERASSIST: &str = r"Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist";

/// Dossier d'une entrée de `usage::KNOWN_FOLDERS` : variable d'environnement, éventuellement suivie d'un sous-dossier
/// (`SystemRoot\System32`).
fn known_folder(entry: &str) -> Option<String> {
    let (variable, tail) = match entry.split_once('\\') {
        Some((variable, tail)) => (variable, Some(tail)),
        None => (entry, None),
    };
    let base = env::var(variable).ok().filter(|v| !v.is_empty())?;
    Some(match tail {
        Some(tail) => format!("{}\\{tail}", base.trim_end_matches('\\')),
        None => base,
    })
}

/// Message français pour une erreur d'entrée/sortie du registre ; l'accès refusé suggère l'élévation en administrateur.
fn describe(error: std::io::Error) -> String {
    if error.kind() == ErrorKind::PermissionDenied {
        tr("accès refusé (relancez Multitool en tant qu'administrateur pour supprimer cette clé)", "access denied (run Multitool as administrator to delete this key)").into()
    } else {
        error.to_string()
    }
}

impl System for WindowsSystem {
    /// Le registre réel de Windows.
    fn registry(&self) -> &dyn RegistryApi {
        &WindowsRegistry
    }

    /// Dossiers où chercher les restes d'un programme : dossiers de programmes et de données, `Temp`, menus Démarrer
    /// et bureaux. Seuls les dossiers existants sont gardés, sans doublon, dans l'ordre d'ajout.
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

    /// Dossier des sauvegardes `.reg` : `%LOCALAPPDATA%\Multitool\Sauvegardes du registre`, ou le dossier temporaire
    /// si `LOCALAPPDATA` n'est pas défini.
    fn backup_dir(&self) -> PathBuf {
        env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(env::temp_dir)
            .join("Multitool")
            .join("Sauvegardes du registre")
    }

    /// Lance la commande de désinstallation et attend sa fin. Un code de sortie non nul n'est pas une erreur
    /// (l'utilisateur peut avoir annulé) : il est décrit dans le `Ok`. `Err` seulement si `cmd` ne démarre pas.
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
            .map_err(|e| tf!("impossible de lancer le désinstalleur : {e}", "could not start the uninstaller: {e}"))?;
        match status.code() {
            Some(0) => Ok(tr("Le désinstalleur du programme s'est terminé (code 0).", "The program's uninstaller finished (code 0).").into()),
            Some(code) => Ok(tf!(
                "Le désinstalleur du programme s'est terminé avec le code {code} (annulé ou échec : les restes ci-dessous sont peut-être encore utilisés).", "The program's uninstaller finished with code {code} (cancelled or failed: the leftovers below may still be in use)."
            )),
            None => Ok(tr("Le désinstalleur du programme s'est terminé.", "The program's uninstaller finished.").into()),
        }
    }

    /// Lit UserAssist (ruche de l'utilisateur, aucun droit particulier). Les valeurs illisibles sont ignorées.
    fn last_launches(&self) -> Vec<Launch> {
        let mut launches = Vec::new();
        let Ok(root) = RegKey::predef(HKEY_CURRENT_USER).open_subkey_with_flags(USERASSIST, KEY_READ | KEY_WOW64_64KEY) else {
            return launches;
        };
        for category in root.enum_keys().filter_map(Result::ok) {
            let Ok(count) = root.open_subkey_with_flags(format!("{category}\\Count"), KEY_READ | KEY_WOW64_64KEY) else {
                continue;
            };
            for (name, value) in count.enum_values().filter_map(Result::ok) {
                if let Some(launch) = usage::launch_from_userassist(&name, &value.bytes, &known_folder) {
                    launches.push(launch);
                }
            }
        }
        launches
    }

    /// `Checkpoint-Computer` (PowerShell) : demande les droits administrateur et la protection du système activée.
    /// La description passe par une variable d'environnement, jamais dans la commande (pas d'injection par un nom de
    /// programme). Windows limite par défaut à un point par 24 h : il le dit sur son flux d'avertissements, repris tel quel.
    fn create_restore_point(&self, description: &str) -> Result<String, String> {
        if !multitool_core::is_elevated() {
            return Err(tr("il faut les droits administrateur (relancez Multitool en administrateur)", "administrator rights are needed (run Multitool as administrator)").into());
        }
        let output = Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command"])
            .arg("$ErrorActionPreference='Stop'; Checkpoint-Computer -Description $env:MULTITOOL_RESTORE_DESCRIPTION -RestorePointType APPLICATION_UNINSTALL *>&1 | Out-String")
            .env("MULTITOOL_RESTORE_DESCRIPTION", description)
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| tf!("PowerShell introuvable : {e}", "PowerShell not found: {e}"))?;
        let text = String::from_utf8_lossy(&output.stdout).trim().to_string();
        if output.status.success() {
            Ok(if text.is_empty() {
                tf!("Point de restauration « {description} » créé.", "Restore point “{description}” created.")
            } else {
                tf!("Point de restauration demandé à Windows. Réponse : {text}", "Restore point requested from Windows. Answer: {text}")
            })
        } else {
            let error = String::from_utf8_lossy(&output.stderr).trim().to_string();
            let reason = if error.is_empty() { text } else { error };
            Err(reason.lines().next().unwrap_or(tr("Windows a refusé", "Windows refused")).trim().to_string())
        }
    }
}
