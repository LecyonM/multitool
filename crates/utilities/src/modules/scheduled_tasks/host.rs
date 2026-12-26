//! Ce dont l'outil a besoin du système : lire des fichiers, lister des dossiers, lancer une commande **en lecture seule**.
//! Trois réalisations : le vrai système, un dossier qui en tient lieu (démonstration), et un faux système pour les tests.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::Duration;

/// Au plus cette taille est lue dans un fichier (une table cron ou une unité systemd est minuscule).
const MAX_READ: u64 = 1024 * 1024;

/// Durée maximale d'une commande (PowerShell met du temps à exporter plusieurs centaines de tâches).
const COMMAND_TIMEOUT: Duration = Duration::from_secs(120);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Os {
    Windows,
    Linux,
    Mac,
}

impl Os {
    pub fn label(self) -> &'static str {
        match self {
            Os::Windows => "Windows",
            Os::Linux => "Linux",
            Os::Mac => "macOS",
        }
    }
}

/// Contenu d'un dossier, ou la raison pour laquelle on ne l'a pas.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Listing {
    /// Noms des éléments, triés.
    Names(Vec<String>),
    /// Le dossier n'existe pas.
    Missing,
    /// Il existe mais le compte actuel n'a pas le droit de le lire.
    Denied,
}

pub trait Host: Send + Sync {
    fn os(&self) -> Os;
    /// Contenu texte d'un fichier (1 Mio au plus), `None` s'il est absent, illisible ou n'est pas un fichier.
    fn read(&self, path: &str) -> Option<String>;
    fn list(&self, dir: &str) -> Listing;
    /// Le fichier est-il exécutable ? `None` si on ne peut pas le savoir.
    fn is_executable(&self, path: &str) -> Option<bool>;
    /// Le chemin existe-t-il ? `None` si on ne peut pas le savoir (système simulé, autre système que celui du chemin).
    fn exists(&self, path: &str) -> Option<bool>;
    fn home(&self) -> Option<String>;
    /// Nom du compte qui lance l'outil.
    fn user(&self) -> Option<String>;
    /// Sortie standard d'une commande, `None` si elle est introuvable, échoue ou dépasse le délai.
    fn run(&self, program: &str, args: &[&str]) -> Option<String>;
}

/// Le vrai système, ou un dossier qui joue le rôle de la racine `/` (démonstration et tests de bout en bout).
pub struct FsHost {
    root: Option<PathBuf>,
}

impl FsHost {
    pub fn real() -> Self {
        Self { root: None }
    }

    #[cfg(any(test, feature = "uninstaller-fixture"))]
    /// Système simulé : `/etc/crontab` devient `<root>/etc/crontab`, et la sortie de la commande `x` est le fichier `<root>/commands/x`.
    pub fn fixture(root: PathBuf) -> Self {
        Self { root: Some(root) }
    }

    fn map(&self, path: &str) -> PathBuf {
        match &self.root {
            Some(root) => root.join(path.trim_start_matches('/')),
            None => PathBuf::from(path),
        }
    }
}

fn env_nonempty(names: &[&str]) -> Option<String> {
    names.iter().find_map(|n| std::env::var(n).ok().filter(|v| !v.is_empty()))
}

impl Host for FsHost {
    fn os(&self) -> Os {
        if cfg!(windows) {
            Os::Windows
        } else if cfg!(target_os = "macos") {
            Os::Mac
        } else {
            Os::Linux
        }
    }

    fn read(&self, path: &str) -> Option<String> {
        let mut bytes = Vec::new();
        fs::File::open(self.map(path)).ok()?.take(MAX_READ).read_to_end(&mut bytes).ok()?;
        Some(String::from_utf8_lossy(&bytes).into_owned())
    }

    fn list(&self, dir: &str) -> Listing {
        match fs::read_dir(self.map(dir)) {
            Ok(entries) => {
                let mut names: Vec<String> = entries.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect();
                names.sort();
                Listing::Names(names)
            }
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => Listing::Denied,
            Err(_) => Listing::Missing,
        }
    }

    #[cfg(unix)]
    fn is_executable(&self, path: &str) -> Option<bool> {
        use std::os::unix::fs::PermissionsExt;
        fs::metadata(self.map(path)).ok().map(|m| m.permissions().mode() & 0o111 != 0)
    }

    #[cfg(not(unix))]
    fn is_executable(&self, _path: &str) -> Option<bool> {
        None
    }

    fn exists(&self, path: &str) -> Option<bool> {
        if self.root.is_some() {
            return None;
        }
        // Un chemin Windows (« C:\… ») n'a de sens que sous Windows, un chemin Unix que hors Windows.
        let windows_path = path.chars().nth(1) == Some(':');
        (windows_path == cfg!(windows)).then(|| Path::new(path).exists())
    }

    fn home(&self) -> Option<String> {
        if self.root.is_some() {
            return Some("/home/demo".into());
        }
        env_nonempty(&["HOME", "USERPROFILE"])
    }

    fn user(&self) -> Option<String> {
        if self.root.is_some() {
            return Some("demo".into());
        }
        env_nonempty(&["USER", "LOGNAME", "USERNAME"])
    }

    fn run(&self, program: &str, args: &[&str]) -> Option<String> {
        if let Some(root) = &self.root {
            return fs::read_to_string(root.join("commands").join(program)).ok();
        }
        let (program, args) = (program.to_string(), args.iter().map(|a| a.to_string()).collect::<Vec<_>>());
        let (sender, receiver) = mpsc::channel();
        std::thread::spawn(move || {
            let mut command = multitool_core::hidden_command(program);
            command.args(args);
            let _ = sender.send(command.output().ok());
        });
        let output = receiver.recv_timeout(COMMAND_TIMEOUT).ok()??;
        output.status.success().then(|| String::from_utf8_lossy(&output.stdout).into_owned())
    }
}

/// Faux système pour les tests : fichiers, droits et sorties de commandes fixés par chaque test.
#[cfg(test)]
pub mod fake {
    use super::*;
    use std::collections::{HashMap, HashSet};

    pub struct FakeHost {
        pub os: Os,
        pub files: HashMap<String, String>,
        pub executable: HashSet<String>,
        pub denied: HashSet<String>,
        /// Fichiers qui figurent dans leur dossier mais que l'on n'a pas le droit de lire.
        pub unreadable: HashSet<String>,
        pub commands: HashMap<String, String>,
        pub existing: Option<HashSet<String>>,
        pub home: Option<String>,
        pub user: Option<String>,
    }

    impl FakeHost {
        pub fn new(os: Os) -> Self {
            Self { os, files: HashMap::new(), executable: HashSet::new(), denied: HashSet::new(), unreadable: HashSet::new(), commands: HashMap::new(), existing: None, home: Some("/home/eliot".into()), user: Some("eliot".into()) }
        }

        pub fn file(mut self, path: &str, text: &str) -> Self {
            self.files.insert(path.into(), text.into());
            self
        }

        pub fn exec(mut self, path: &str, text: &str) -> Self {
            self.executable.insert(path.into());
            self.file(path, text)
        }

        pub fn command(mut self, program: &str, output: &str) -> Self {
            self.commands.insert(program.into(), output.into());
            self
        }

        pub fn unreadable(mut self, path: &str) -> Self {
            self.unreadable.insert(path.into());
            self.file(path, "")
        }

        pub fn deny(mut self, dir: &str) -> Self {
            self.denied.insert(dir.into());
            self
        }
    }

    impl Host for FakeHost {
        fn os(&self) -> Os {
            self.os
        }

        fn read(&self, path: &str) -> Option<String> {
            if self.unreadable.contains(path) {
                return None;
            }
            self.files.get(path).cloned()
        }

        fn list(&self, dir: &str) -> Listing {
            if self.denied.contains(dir) {
                return Listing::Denied;
            }
            let prefix = format!("{}/", dir.trim_end_matches('/'));
            let mut names: Vec<String> = self.files.keys().filter_map(|k| k.strip_prefix(&prefix)).map(|rest| rest.split('/').next().unwrap_or(rest).to_string()).collect();
            names.sort();
            names.dedup();
            if names.is_empty() {
                Listing::Missing
            } else {
                Listing::Names(names)
            }
        }

        fn is_executable(&self, path: &str) -> Option<bool> {
            self.files.contains_key(path).then(|| self.executable.contains(path))
        }

        fn exists(&self, path: &str) -> Option<bool> {
            self.existing.as_ref().map(|set| set.contains(path))
        }

        fn home(&self) -> Option<String> {
            self.home.clone()
        }

        fn user(&self) -> Option<String> {
            self.user.clone()
        }

        fn run(&self, program: &str, _args: &[&str]) -> Option<String> {
            self.commands.get(program).cloned()
        }
    }
}
