//! Ce dont l'outil a besoin du système : lire des fichiers, lister des dossiers, lancer une commande **en lecture seule**.
//! Trois réalisations : le vrai système, un dossier qui en tient lieu (démonstration), et un faux système pour les tests.

use std::fs;
use std::io::{Read, Write};
use std::process::Stdio;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::Duration;

use multitool_core::i18n::tr;
use multitool_core::tf;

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
    /// Contenu brut d'un fichier, avec la même limite (pour les formats binaires).
    fn read_bytes(&self, path: &str) -> Option<Vec<u8>> {
        self.read(path).map(String::into_bytes)
    }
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

    // Ce qui suit modifie le système : seul `change.rs` s'en sert, à la demande de l'utilisateur. Refusé par défaut.

    /// Lance une commande qui modifie, avec des variables d'environnement et un texte sur son entrée. `Err` : ce qu'elle a répondu.
    fn change(&self, _program: &str, _args: &[&str], _env: &[(&str, &str)], _stdin: &str) -> Result<String, String> {
        Err(read_only())
    }
    /// Contenu exact d'un vrai fichier (ni lien ni dossier) ; refusé s'il est trop gros pour être sauvegardé en entier.
    fn read_exact(&self, _path: &str) -> Result<Vec<u8>, String> {
        Err(read_only())
    }
    /// Remplace le contenu d'un fichier existant, sans changer ni son propriétaire ni ses droits.
    fn replace(&self, _path: &str, _bytes: &[u8]) -> Result<(), String> {
        Err(read_only())
    }
    /// Crée un fichier ; échoue s'il existe déjà.
    fn create(&self, _path: &str, _bytes: &[u8], _mode: u32) -> Result<(), String> {
        Err(read_only())
    }
    /// Droits Unix d'un vrai fichier (ni lien ni dossier).
    fn mode(&self, _path: &str) -> Result<u32, String> {
        Err(read_only())
    }
    fn set_mode(&self, _path: &str, _mode: u32) -> Result<(), String> {
        Err(read_only())
    }
    fn remove(&self, _path: &str) -> Result<(), String> {
        Err(read_only())
    }
    /// Dossier des sauvegardes des tâches supprimées.
    fn store(&self) -> PathBuf {
        PathBuf::new()
    }
}

fn read_only() -> String {
    tr("modification impossible sur ce système", "no change possible on this system").to_string()
}

/// Au plus cette taille pour un script que l'on sauvegarde avant de le supprimer.
const MAX_BACKUP: u64 = 16 * 1024 * 1024;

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

impl FsHost {
    /// Le chemin réel d'un fichier ordinaire. Un lien est refusé : agir sur lui toucherait un fichier situé ailleurs.
    fn regular(&self, path: &str) -> Result<PathBuf, String> {
        let real = self.map(path);
        let kind = fs::symlink_metadata(&real).map_err(|e| explain(path, &e))?;
        if kind.is_file() {
            Ok(real)
        } else {
            Err(tf!("{path} est un lien ou un dossier : modifiez-le à la main", "{path} is a link or a folder: change it by hand"))
        }
    }
}

fn explain(path: &str, error: &std::io::Error) -> String {
    match error.kind() {
        // Le texte anglais du système est reconnu plus loin, quelle que soit la langue.
        std::io::ErrorKind::PermissionDenied => tf!("{path} : Permission denied", "{path}: Permission denied"),
        std::io::ErrorKind::AlreadyExists => tf!("{path} existe déjà", "{path} already exists"),
        std::io::ErrorKind::NotFound => tf!("{path} n'existe plus", "{path} no longer exists"),
        _ => tf!("{path} : {error}", "{path}: {error}"),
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
        self.read_bytes(path).map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
    }

    fn read_bytes(&self, path: &str) -> Option<Vec<u8>> {
        let mut bytes = Vec::new();
        fs::File::open(self.map(path)).ok()?.take(MAX_READ).read_to_end(&mut bytes).ok()?;
        Some(bytes)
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

    fn change(&self, program: &str, args: &[&str], env: &[(&str, &str)], stdin: &str) -> Result<String, String> {
        #[cfg(any(test, feature = "uninstaller-fixture"))]
        if let Some(root) = &self.root {
            return super::simulated::change(root, program, args, stdin);
        }
        let mut command = multitool_core::hidden_command(program);
        command.args(args).envs(env.iter().copied()).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = command.spawn().map_err(|e| tf!("{program} : {e}", "{program}: {e}"))?;
        if let Some(mut pipe) = child.stdin.take() {
            // Une commande qui ne lit pas son entrée la ferme : ce n'est pas une erreur, son code de retour dira le reste.
            let _ = pipe.write_all(stdin.as_bytes());
        }
        let (sender, receiver) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = sender.send(child.wait_with_output());
        });
        let output = match receiver.recv_timeout(COMMAND_TIMEOUT) {
            Ok(output) => output.map_err(|e| tf!("{program} : {e}", "{program}: {e}"))?,
            Err(_) => return Err(tf!("{program} n'a pas répondu à temps ; actualisez la liste pour voir où en est la tâche", "{program} did not answer in time; refresh the list to see the state of the task")),
        };
        let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).trim_end().to_string();
        if output.status.success() {
            return Ok(String::from_utf8_lossy(&output.stdout).into_owned());
        }
        let (out, err) = (text(&output.stdout), text(&output.stderr));
        Err(match (err.is_empty(), out.is_empty()) {
            (false, _) => err,
            (true, false) => out,
            _ => tf!("{program} a échoué ({})", "{program} failed ({})", output.status),
        })
    }

    fn read_exact(&self, path: &str) -> Result<Vec<u8>, String> {
        let real = self.regular(path)?;
        let mut bytes = Vec::new();
        fs::File::open(real).and_then(|f| f.take(MAX_BACKUP + 1).read_to_end(&mut bytes)).map_err(|e| explain(path, &e))?;
        if bytes.len() as u64 > MAX_BACKUP {
            return Err(tf!("{path} dépasse 16 Mio", "{path} is larger than 16 MiB"));
        }
        Ok(bytes)
    }

    /// Écrit dans le fichier même, sans passer par une copie renommée : propriétaire, droits et étiquette SELinux restent ceux d'origine.
    fn replace(&self, path: &str, bytes: &[u8]) -> Result<(), String> {
        let real = self.regular(path)?;
        let write = || {
            let mut file = fs::OpenOptions::new().write(true).open(&real)?;
            file.write_all(bytes)?;
            file.set_len(bytes.len() as u64)?;
            file.sync_all()
        };
        write().map_err(|e| explain(path, &e))
    }

    #[cfg(unix)]
    fn create(&self, path: &str, bytes: &[u8], mode: u32) -> Result<(), String> {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let real = self.map(path);
        let mut file = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&real).map_err(|e| explain(path, &e))?;
        file.write_all(bytes).and_then(|()| file.set_permissions(fs::Permissions::from_mode(mode))).map_err(|e| explain(path, &e))
    }

    #[cfg(unix)]
    fn mode(&self, path: &str) -> Result<u32, String> {
        use std::os::unix::fs::PermissionsExt;
        let real = self.regular(path)?;
        fs::metadata(real).map(|m| m.permissions().mode() & 0o7777).map_err(|e| explain(path, &e))
    }

    #[cfg(unix)]
    fn set_mode(&self, path: &str, mode: u32) -> Result<(), String> {
        use std::os::unix::fs::PermissionsExt;
        let real = self.regular(path)?;
        fs::set_permissions(real, fs::Permissions::from_mode(mode)).map_err(|e| explain(path, &e))
    }

    fn remove(&self, path: &str) -> Result<(), String> {
        fs::remove_file(self.regular(path)?).map_err(|e| explain(path, &e))
    }

    fn store(&self) -> PathBuf {
        match &self.root {
            Some(root) => root.join("deleted-tasks"),
            None => crate::util::data_dir().join("deleted-tasks"),
        }
    }
}

/// Faux système pour les tests : fichiers, droits et sorties de commandes fixés par chaque test.
#[cfg(test)]
pub mod fake {
    use super::*;
    use std::collections::{HashMap, HashSet};
    use std::sync::Mutex;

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
        /// Réponses successives aux commandes qui modifient, et ce qui a été demandé (programme, arguments, environnement, entrée).
        pub answers: Mutex<Vec<Result<String, String>>>,
        pub asked: Mutex<Vec<Asked>>,
        pub store: PathBuf,
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Asked {
        pub program: String,
        pub args: Vec<String>,
        pub env: Vec<(String, String)>,
        pub stdin: String,
    }

    impl FakeHost {
        pub fn new(os: Os) -> Self {
            Self { os, files: HashMap::new(), executable: HashSet::new(), denied: HashSet::new(), unreadable: HashSet::new(), commands: HashMap::new(), existing: None, home: Some("/home/eliot".into()), user: Some("eliot".into()), answers: Mutex::new(Vec::new()), asked: Mutex::new(Vec::new()), store: PathBuf::new() }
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

        fn change(&self, program: &str, args: &[&str], env: &[(&str, &str)], stdin: &str) -> Result<String, String> {
            let own = |s: &&str| s.to_string();
            self.asked.lock().unwrap().push(Asked { program: program.into(), args: args.iter().map(own).collect(), env: env.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect(), stdin: stdin.into() });
            let mut answers = self.answers.lock().unwrap();
            if answers.is_empty() {
                return Err("réponse non prévue par le test".into());
            }
            answers.remove(0)
        }

        fn store(&self) -> PathBuf {
            self.store.clone()
        }
    }
}
