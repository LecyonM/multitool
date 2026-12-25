//! Linux : fichiers `.desktop` du dossier `autostart`. Désactiver = écrire `Hidden=true` dans la
//! copie de l'utilisateur (`~/.config/autostart`), qui prime sur celle du système, sans jamais
//! toucher à `/etc/xdg/autostart`.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use super::boot::{self, BootInfo};
use super::{Backend, Entry};

use multitool_core::i18n::tr;

pub struct Autostart {
    user_dir: PathBuf,
    system_dirs: Vec<PathBuf>,
    /// Vrai sur la vraie machine : on peut interroger `systemd-analyze` (pas dans les essais, qui doivent rester isolés).
    probe_system: bool,
}

impl Autostart {
    pub fn new(user_dir: PathBuf, system_dirs: Vec<PathBuf>) -> Self {
        Self { user_dir, system_dirs, probe_system: false }
    }

    /// Gestionnaire du dossier `autostart` de l'utilisateur (`$XDG_CONFIG_HOME` ou `~/.config`).
    #[cfg(all(unix, not(target_os = "macos")))]
    pub fn for_current_user() -> Option<Self> {
        let config = std::env::var_os("XDG_CONFIG_HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .or_else(|| {
                std::env::var_os("HOME").filter(|v| !v.is_empty()).map(|h| PathBuf::from(h).join(".config"))
            })?;
        let system = std::env::var("XDG_CONFIG_DIRS").unwrap_or_else(|_| "/etc/xdg".into());
        let system_dirs = system
            .split(':')
            .filter(|d| !d.is_empty())
            .map(|d| Path::new(d).join("autostart"))
            .collect();
        Some(Self { probe_system: true, ..Self::new(config.join("autostart"), system_dirs) })
    }

    /// Fichier effectif pour un nom : celui de l'utilisateur, sinon le premier du système.
    fn source(&self, file: &str) -> Option<PathBuf> {
        std::iter::once(&self.user_dir)
            .chain(self.system_dirs.iter())
            .map(|dir| dir.join(file))
            .find(|path| path.is_file())
    }
}

/// Vrai pour un nom de fichier `.desktop` simple (ni chemin, ni fichier caché).
fn is_desktop_file_name(name: &str) -> bool {
    name.ends_with(".desktop") && !name.contains(['/', '\\']) && !name.starts_with('.')
}

/// Valeur d'une clé dans la section `[Desktop Entry]` (première occurrence).
fn value<'a>(content: &'a str, key: &str) -> Option<&'a str> {
    let mut inside = false;
    for line in content.lines().map(str::trim) {
        if line.starts_with('[') {
            inside = line == "[Desktop Entry]";
        } else if inside {
            if let Some((k, v)) = line.split_once('=') {
                if k.trim() == key {
                    return Some(v.trim());
                }
            }
        }
    }
    None
}

/// Vrai si le fichier n'est ni caché (`Hidden=true`) ni désactivé par GNOME (`X-GNOME-Autostart-enabled=false`).
fn is_enabled(content: &str) -> bool {
    let off = |key: &str, falsy: &str| value(content, key).is_some_and(|v| v.eq_ignore_ascii_case(falsy));
    !off("Hidden", "true") && !off("X-GNOME-Autostart-enabled", "false")
}

/// Fixe `key=new` dans `[Desktop Entry]` (remplace ou ajoute), le reste du fichier est intact.
fn set_key(content: &str, key: &str, new: &str) -> String {
    let mut out = Vec::new();
    let (mut inside, mut done) = (false, false);
    let mut insert_at = None;
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') {
            if inside && !done {
                insert_at.get_or_insert(out.len());
            }
            inside = trimmed == "[Desktop Entry]";
        } else if inside && trimmed.split_once('=').is_some_and(|(k, _)| k.trim() == key) {
            if !done {
                out.push(format!("{key}={new}"));
                done = true;
            }
            continue;
        }
        out.push(line.to_string());
    }
    if !done {
        let line = format!("{key}={new}");
        match insert_at {
            Some(at) => out.insert(at, line),
            None if out.iter().any(|l| l.trim() == "[Desktop Entry]") => out.push(line),
            None => {
                out.insert(0, "[Desktop Entry]".into());
                out.insert(1, line);
            }
        }
    }
    out.join("\n") + "\n"
}

impl Backend for Autostart {
    fn entries(&self) -> Vec<Entry> {
        // Le premier dossier qui contient le fichier gagne : l'utilisateur d'abord.
        let mut found: BTreeMap<String, (PathBuf, bool)> = BTreeMap::new();
        for (index, dir) in std::iter::once(&self.user_dir).chain(self.system_dirs.iter()).enumerate() {
            let Ok(read) = fs::read_dir(dir) else { continue };
            for item in read.flatten() {
                let name = item.file_name().to_string_lossy().into_owned();
                if is_desktop_file_name(&name) {
                    found.entry(name).or_insert((item.path(), index == 0));
                }
            }
        }
        found
            .into_iter()
            .filter_map(|(file, (path, is_user))| {
                let content = fs::read_to_string(&path).ok()?;
                // Entrées réservées à d'autres environnements : on ne les montre pas.
                let command = value(&content, "Exec").unwrap_or_default().to_string();
                let name = value(&content, "Name")
                    .filter(|n| !n.is_empty())
                    .unwrap_or(file.trim_end_matches(".desktop"))
                    .to_string();
                Some(Entry {
                    id: file,
                    name,
                    command,
                    origin: if is_user { tr("Dossier de l'utilisateur", "User folder").into() } else { tr("Système", "System").into() },
                    enabled: is_enabled(&content),
                })
            })
            .collect()
    }

    /// Temps du dernier démarrage d'après `systemd-analyze` (sans détail par programme : la colonne « Impact » n'apparaît
    /// pas). Dans les essais (`uninstaller-fixture`), `boot_events.json` du dossier d'essai tient lieu de journal Windows.
    fn boot_info(&self) -> BootInfo {
        #[cfg(feature = "uninstaller-fixture")]
        if let Ok(text) = fs::read_to_string(self.user_dir.join("boot_events.json")) {
            return boot::parse_boot_events(&text).unwrap_or_else(|note| BootInfo { note, ..BootInfo::default() });
        }
        if !self.probe_system {
            return BootInfo::default();
        }
        let summary = std::process::Command::new("systemd-analyze")
            .arg("time")
            .env("LC_ALL", "C")
            .output()
            .ok()
            .filter(|o| o.status.success())
            .and_then(|o| boot::parse_systemd_analyze(&String::from_utf8_lossy(&o.stdout)));
        BootInfo { summary, ..BootInfo::default() }
    }

    fn set_enabled(&self, id: &str, enabled: bool) -> Result<(), String> {
        if !is_desktop_file_name(id) {
            return Err(tr("nom de fichier invalide", "invalid file name").into());
        }
        let source = self.source(id).ok_or(tr("fichier introuvable", "file not found"))?;
        let content = fs::read_to_string(&source).map_err(|e| e.to_string())?;
        let mut updated = set_key(&content, "Hidden", if enabled { "false" } else { "true" });
        if value(&updated, "X-GNOME-Autostart-enabled").is_some() {
            updated = set_key(&updated, "X-GNOME-Autostart-enabled", if enabled { "true" } else { "false" });
        }
        fs::create_dir_all(&self.user_dir).map_err(|e| e.to_string())?;
        fs::write(self.user_dir.join(id), updated).map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("mt-startup-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    const APP: &str = "[Desktop Entry]\nType=Application\nName=Sync\nExec=sync --quiet\n";

    fn setup(name: &str) -> (Autostart, PathBuf, PathBuf) {
        let base = scratch(name);
        let (user, system) = (base.join("user"), base.join("system"));
        fs::create_dir_all(&user).unwrap();
        fs::create_dir_all(&system).unwrap();
        (Autostart::new(user.clone(), vec![system.clone()]), user, system)
    }

    #[test]
    fn user_files_are_listed_with_name_and_command() {
        let (backend, user, _) = setup("startup_list");
        fs::write(user.join("sync.desktop"), APP).unwrap();
        fs::write(user.join("notes.txt"), "pas un lanceur").unwrap();
        let entries = backend.entries();
        assert_eq!(entries.len(), 1);
        assert_eq!((entries[0].name.as_str(), entries[0].command.as_str()), ("Sync", "sync --quiet"));
        assert!(entries[0].enabled);
    }

    #[test]
    fn disabling_writes_hidden_and_keeps_the_rest() {
        let (backend, user, _) = setup("startup_toggle");
        fs::write(user.join("sync.desktop"), APP).unwrap();
        backend.set_enabled("sync.desktop", false).unwrap();
        let text = fs::read_to_string(user.join("sync.desktop")).unwrap();
        assert!(text.contains("Hidden=true") && text.contains("Exec=sync --quiet"));
        assert!(!backend.entries()[0].enabled);
        backend.set_enabled("sync.desktop", true).unwrap();
        assert!(backend.entries()[0].enabled);
        assert_eq!(fs::read_to_string(user.join("sync.desktop")).unwrap().matches("Hidden").count(), 1);
    }

    #[test]
    fn system_entry_is_overridden_not_modified() {
        let (backend, user, system) = setup("startup_system");
        fs::write(system.join("agent.desktop"), APP).unwrap();
        assert_eq!(backend.entries()[0].origin, "Système");
        backend.set_enabled("agent.desktop", false).unwrap();
        assert_eq!(fs::read_to_string(system.join("agent.desktop")).unwrap(), APP);
        assert!(user.join("agent.desktop").is_file());
        let entries = backend.entries();
        assert_eq!(entries.len(), 1);
        assert!(!entries[0].enabled);
    }

    #[test]
    fn gnome_flag_is_kept_in_step() {
        let (backend, user, _) = setup("startup_gnome");
        fs::write(user.join("a.desktop"), format!("{APP}X-GNOME-Autostart-enabled=true\n")).unwrap();
        backend.set_enabled("a.desktop", false).unwrap();
        assert!(!backend.entries()[0].enabled);
        backend.set_enabled("a.desktop", true).unwrap();
        assert!(backend.entries()[0].enabled);
    }

    #[test]
    fn hidden_is_added_inside_the_main_section_even_before_other_sections() {
        let text = "[Desktop Entry]\nName=X\n[Desktop Action a]\nName=Y\n";
        let out = set_key(text, "Hidden", "true");
        assert_eq!(out, "[Desktop Entry]\nName=X\nHidden=true\n[Desktop Action a]\nName=Y\n");
    }

    #[test]
    fn path_tricks_and_missing_files_are_refused() {
        let (backend, _, _) = setup("startup_guard");
        assert!(backend.set_enabled("../evil.desktop", false).is_err());
        assert!(backend.set_enabled("nope.desktop", false).is_err());
        assert!(backend.set_enabled("passwd", false).is_err());
    }
}
