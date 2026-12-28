//! Sauvegarde des tâches supprimées : un petit fichier JSON par tâche, dans le dossier de données de Multitool, lisible par son
//! seul propriétaire (une commande planifiée contient parfois un mot de passe). Il disparaît quand la tâche est restaurée.

use std::fs;
use std::io::Write;
use std::path::Path;

use multitool_core::i18n::tr;
use multitool_core::tf;
use serde::{Deserialize, Serialize};

use super::change::Handle;
use super::host::Host;
use super::task::{Source, Task};
use crate::modules::encoding_toolbox::{b64_decode, b64_encode, utc_text};

/// Ce qu'il faut pour remettre la tâche en place, selon sa nature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Payload {
    /// Ligne cron : son texte est dans l'identifiant, voici son ancien numéro (à partir de 0).
    Line { index: usize },
    File { content: String, mode: u32 },
    Unit { content: String, mode: u32, enabled: bool },
    Xml { xml: String },
}

impl Payload {
    pub fn file(bytes: &[u8], mode: u32) -> Self {
        Payload::File { content: encode(bytes), mode }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Backup {
    pub deleted_at: i64,
    pub source: Source,
    pub name: String,
    pub when: String,
    pub command: String,
    pub account: String,
    pub handle: Handle,
    pub payload: Payload,
}

impl Backup {
    pub fn of(task: &Task, payload: Payload, now: i64) -> Self {
        let handle = task.handle.clone().unwrap_or(Handle::Deleted { file: String::new() });
        Self { deleted_at: now, source: task.source, name: task.name.clone(), when: task.when.clone(), command: task.command.clone(), account: task.account.clone(), handle, payload }
    }

    /// La ligne montrée dans le tableau, avec les tâches supprimées.
    fn into_task(self, file: String) -> Task {
        let mut task = Task::new(self.source, self.name);
        (task.when, task.command, task.account) = (self.when, self.command.clone(), self.account);
        task.commands = vec![self.command];
        task.enabled = Some(false);
        let when = utc_text(self.deleted_at);
        task.notes.push(tf!("supprimée ici le {when}, sauvegarde conservée", "deleted here on {when}, backup kept"));
        task.handle = Some(Handle::Deleted { file });
        task
    }
}

pub fn encode(bytes: &[u8]) -> String {
    b64_encode(bytes, false)
}

pub fn decode(text: &str) -> Result<Vec<u8>, String> {
    b64_decode(text)
}

/// Écrit la sauvegarde et la relit ; renvoie le nom du fichier.
pub fn save(host: &dyn Host, backup: &Backup) -> Result<String, String> {
    let dir = host.store();
    private_dir(&dir).map_err(|e| e.to_string())?;
    let text = serde_json::to_string_pretty(backup).map_err(|e| e.to_string())?;
    for n in 1..1000 {
        let name = format!("{}-{n}.json", backup.deleted_at);
        match private_file(&dir.join(&name)) {
            Ok(mut file) => {
                file.write_all(text.as_bytes()).and_then(|()| file.sync_all()).map_err(|e| e.to_string())?;
                return match load(host, &name) {
                    Ok(read) if read == *backup => Ok(name),
                    _ => Err(tr("la sauvegarde relue est différente", "the backup read back is different").into()),
                };
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e.to_string()),
        }
    }
    Err(tr("trop de sauvegardes au même instant", "too many backups at the same moment").into())
}

fn private_dir(dir: &Path) -> std::io::Result<()> {
    fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn private_file(path: &Path) -> std::io::Result<fs::File> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

/// Un nom de sauvegarde ne contient que des chiffres et un tiret : il ne peut pas désigner un autre dossier.
fn valid(name: &str) -> bool {
    name.strip_suffix(".json").is_some_and(|stem| !stem.is_empty() && stem.chars().all(|c| c.is_ascii_digit() || c == '-'))
}

pub fn load(host: &dyn Host, name: &str) -> Result<Backup, String> {
    if !valid(name) {
        return Err(tr("nom de sauvegarde incorrect", "invalid backup name").into());
    }
    let text = fs::read_to_string(host.store().join(name)).map_err(|e| tf!("sauvegarde illisible : {e}", "unreadable backup: {e}"))?;
    serde_json::from_str(&text).map_err(|e| tf!("sauvegarde illisible : {e}", "unreadable backup: {e}"))
}

pub fn forget(host: &dyn Host, name: &str) {
    if valid(name) {
        let _ = fs::remove_file(host.store().join(name));
    }
}

/// Les tâches supprimées ici et encore restaurables, la plus récente en premier.
pub fn list(host: &dyn Host) -> Vec<Task> {
    let Ok(entries) = fs::read_dir(host.store()) else { return Vec::new() };
    let names = entries.flatten().map(|e| e.file_name().to_string_lossy().into_owned());
    let mut found: Vec<(i64, String, Backup)> = names.filter_map(|name| load(host, &name).ok().map(|b| (b.deleted_at, name, b))).collect();
    found.sort_by(|a, b| (b.0, &b.1).cmp(&(a.0, &a.1)));
    found.into_iter().map(|(_, name, backup)| backup.into_task(name)).collect()
}
