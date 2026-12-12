//! Ce dont l'audit a besoin du système, réel ou simulé.

#[cfg(test)]
use std::collections::HashMap;
use std::fs;
use std::process::Command;
use std::sync::mpsc;
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Os {
    Windows,
    Linux,
    Other,
}

impl Os {
    pub fn label(self) -> &'static str {
        match self {
            Os::Windows => "Windows",
            Os::Linux => "Linux",
            Os::Other => "macOS ou autre (ports seulement)",
        }
    }
}

pub trait Host: Send + Sync {
    fn os(&self) -> Os;
    /// Contenu texte d'un fichier lisible, sinon `None`.
    fn read(&self, path: &str) -> Option<String>;
    /// Noms des fichiers d'un dossier.
    fn list(&self, dir: &str) -> Vec<String>;
    /// Droits Unix d'un fichier (`0o644`…), `None` hors Unix ou si absent.
    fn mode(&self, path: &str) -> Option<u32>;
    /// Dossier personnel de l'utilisateur qui lance l'audit.
    fn home(&self) -> Option<String>;
    /// Sortie standard d'une commande **en lecture seule**, `None` si elle échoue ou dépasse 40 s.
    fn run(&self, program: &str, args: &[&str]) -> Option<String>;
}

pub struct RealHost;

impl Host for RealHost {
    fn os(&self) -> Os {
        if cfg!(windows) {
            Os::Windows
        } else if cfg!(target_os = "linux") {
            Os::Linux
        } else {
            Os::Other
        }
    }

    fn read(&self, path: &str) -> Option<String> {
        fs::read_to_string(path).ok()
    }

    fn list(&self, dir: &str) -> Vec<String> {
        fs::read_dir(dir)
            .map(|d| d.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect())
            .unwrap_or_default()
    }

    fn home(&self) -> Option<String> {
        std::env::var(if cfg!(windows) { "USERPROFILE" } else { "HOME" }).ok().filter(|h| !h.is_empty())
    }

    #[cfg(unix)]
    fn mode(&self, path: &str) -> Option<u32> {
        use std::os::unix::fs::PermissionsExt;
        fs::metadata(path).ok().map(|m| m.permissions().mode() & 0o7777)
    }

    #[cfg(not(unix))]
    fn mode(&self, _path: &str) -> Option<u32> {
        None
    }

    fn run(&self, program: &str, args: &[&str]) -> Option<String> {
        let (program, args) = (program.to_string(), args.iter().map(|a| a.to_string()).collect::<Vec<_>>());
        let (sender, receiver) = mpsc::channel();
        std::thread::spawn(move || {
            let mut command = Command::new(program);
            command.args(args);
            #[cfg(windows)]
            {
                use std::os::windows::process::CommandExt;
                command.creation_flags(0x0800_0000);
            }
            let _ = sender.send(command.output().ok());
        });
        let output = receiver.recv_timeout(Duration::from_secs(40)).ok()??;
        output.status.success().then(|| String::from_utf8_lossy(&output.stdout).into_owned())
    }
}

/// Faux système : fichiers, droits et sorties de commandes fixés par le test.
#[cfg(test)]
pub struct FakeHost {
    pub os: Os,
    pub files: HashMap<String, String>,
    pub modes: HashMap<String, u32>,
    pub commands: HashMap<String, String>,
    pub home: Option<String>,
}

#[cfg(test)]
impl FakeHost {
    fn empty(os: Os) -> Self {
        Self { os, files: HashMap::new(), modes: HashMap::new(), commands: HashMap::new(), home: Some(if os == Os::Windows { "C:\\Users\\eliot".into() } else { "/home/eliot".into() }) }
    }

    /// Windows : le script PowerShell répond `clé=valeur` pour chaque paire donnée.
    pub fn windows(pairs: &[(&str, &str)]) -> Self {
        let mut host = Self::empty(Os::Windows);
        let script: String = pairs.iter().map(|(k, v)| format!("{k}={v}\n")).collect();
        host.commands.insert("powershell".into(), script);
        host
    }

    /// Sortie du second script PowerShell (contrôles avancés).
    pub fn deep_windows(mut self, text: &str) -> Self {
        self.commands.insert("powershell:deep".into(), text.to_string());
        self
    }

    pub fn linux_good() -> Self {
        let mut host = Self::empty(Os::Linux);
        host.files.insert("/proc/sys/kernel/randomize_va_space".into(), "2\n".into());
        host.files.insert("/etc/ufw/ufw.conf".into(), "ENABLED=yes\n".into());
        host.files.insert("/etc/ssh/sshd_config".into(), "PermitRootLogin no\nPasswordAuthentication no\n".into());
        host.modes.insert("/etc/shadow".into(), 0o640);
        host.modes.insert("/etc/passwd".into(), 0o644);
        host
    }

    pub fn linux_bad() -> Self {
        let mut host = Self::empty(Os::Linux);
        host.files.insert("/proc/sys/kernel/randomize_va_space".into(), "0\n".into());
        host.files.insert("/etc/ssh/sshd_config".into(), "PermitRootLogin yes\nPasswordAuthentication yes\n".into());
        host.files.insert("/etc/shadow".into(), "root:$6$x:1::::::\nbob::1::::::\n".into());
        host.files.insert("/var/run/reboot-required".into(), String::new());
        host.modes.insert("/etc/shadow".into(), 0o644);
        host.modes.insert("/etc/passwd".into(), 0o666);
        host.files.insert(
            "/proc/net/tcp".into(),
            "  sl  local_address rem_address   st\n   0: 00000000:0017 00000000:0000 0A\n   1: 0100007F:0CEA 00000000:0000 0A\n".into(),
        );
        host
    }
}

#[cfg(test)]
impl Host for FakeHost {
    fn os(&self) -> Os {
        self.os
    }
    fn read(&self, path: &str) -> Option<String> {
        self.files.get(path).cloned()
    }
    fn list(&self, dir: &str) -> Vec<String> {
        let prefix = format!("{dir}/");
        self.files.keys().filter_map(|k| k.strip_prefix(&prefix)).filter(|n| !n.contains('/')).map(String::from).collect()
    }
    fn mode(&self, path: &str) -> Option<u32> {
        self.modes.get(path).copied()
    }
    fn home(&self) -> Option<String> {
        self.home.clone()
    }
    /// Cherche d'abord « programme arg1 arg2 », puis « programme:deep » pour le second script PowerShell (repéré par
    /// son marqueur), puis « programme ».
    fn run(&self, program: &str, args: &[&str]) -> Option<String> {
        let joined = args.join(" ");
        if let Some(v) = self.commands.get(&format!("{program} {joined}")) {
            return Some(v.clone());
        }
        if joined.contains("multitool:deep") {
            return self.commands.get(&format!("{program}:deep")).cloned();
        }
        self.commands.get(program).cloned()
    }

}
