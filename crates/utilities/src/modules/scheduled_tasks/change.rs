//! Désactiver, réactiver, supprimer ou restaurer une tâche planifiée.
//!
//! Règles suivies partout : on ne touche qu'à la tâche demandée, retrouvée telle qu'elle a été affichée ; une suppression est
//! toujours précédée d'une sauvegarde complète (`backup.rs`) ; après chaque changement, on relit pour s'assurer qu'il a eu lieu.

use multitool_core::i18n::tr;
use multitool_core::tf;
use serde::{Deserialize, Serialize};

use super::backup::{self, Backup, Payload};
use super::host::Host;
use super::task::Task;
use super::winsched;

/// Placé devant une ligne cron désactivée : cron n'y voit qu'un commentaire, l'outil sait la remettre en service.
pub const OFF: &str = "#multitool-off ";

/// De quoi retrouver une tâche pour agir dessus. Sa forme JSON sert d'identifiant à la ligne du tableau.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Handle {
    /// Ligne d'un fichier cron du système : le texte exact, et son rang parmi les lignes identiques.
    CronFile { path: String, raw: String, nth: usize },
    /// Ligne de la table d'un utilisateur, modifiée par la commande `crontab`.
    CronUser { user: String, raw: String, nth: usize },
    /// Script d'un dossier `cron.daily` et consorts.
    Script { path: String },
    /// Minuterie systemd, avec le fichier qui la définit.
    Timer { unit: String, user: bool, file: String },
    /// Chemin complet de la tâche dans le Planificateur Windows.
    Windows { path: String },
    /// Tâche de launchd (macOS) : lue seulement.
    Launchd { path: String },
    /// Tâche déjà supprimée par l'outil : nom de sa sauvegarde.
    Deleted { file: String },
}

impl Handle {
    pub fn key(&self) -> String {
        serde_json::to_string(self).unwrap_or_default()
    }

    /// Rang parmi des lignes identiques : on traite les dernières d'abord, pour ne pas décaler les autres.
    pub fn rank(&self) -> usize {
        match self {
            Handle::CronFile { nth, .. } | Handle::CronUser { nth, .. } => *nth,
            _ => 0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Change {
    Disable,
    Enable,
    Delete,
}

type Done = Result<(), String>;

/// Applique un changement à une tâche.
pub fn apply(host: &dyn Host, task: &Task, change: Change, now: i64) -> Done {
    let handle = task.handle.as_ref().ok_or_else(|| tr("cette tâche ne peut pas être modifiée ici", "this task cannot be changed here").to_string())?;
    match (change, task.enabled) {
        (_, _) if matches!(handle, Handle::Deleted { .. }) => {}
        _ if matches!(handle, Handle::Launchd { .. }) => {}
        (Change::Disable, Some(false)) => return Err(tr("déjà désactivée", "already disabled").into()),
        (Change::Enable, Some(true)) => return Err(tr("déjà active", "already enabled").into()),
        _ => {}
    }
    let done = match handle {
        Handle::CronFile { .. } | Handle::CronUser { .. } => cron(host, task, handle, change, now),
        Handle::Script { path } => script(host, task, path, change, now),
        Handle::Timer { unit, user, file } => timer(host, task, &Systemctl { host, user: *user }, unit, file, change, now),
        Handle::Windows { path } => windows(host, task, path, change, now),
        Handle::Launchd { .. } => Err(tr(
            "les tâches de launchd sont lues mais pas modifiées ici (sous macOS : « launchctl disable » et « launchctl enable »)",
            "launchd tasks are read but not changed here (on macOS: “launchctl disable” and “launchctl enable”)",
        )
        .into()),
        Handle::Deleted { file } if change == Change::Enable => restore(host, file),
        Handle::Deleted { .. } => Err(tr("déjà supprimée ; « Réactiver ou restaurer » la remet en place", "already deleted; “Re-enable or restore” puts it back").into()),
    };
    done.map_err(|error| with_hint(&error))
}

/// Ajoute la marche à suivre quand le système refuse faute de droits.
fn with_hint(error: &str) -> String {
    const REFUSALS: [&str; 9] = ["permission denied", "access is denied", "access denied", "accès refusé", "0x80070005", "interactive authentication required", "authentication is required", "must be privileged", "not permitted"];
    let lower = error.to_lowercase();
    let error = error.trim();
    if REFUSALS.iter().any(|r| lower.contains(r)) {
        tf!("droits insuffisants, relancez Multitool en administrateur ({error})", "insufficient rights, restart Multitool as administrator ({error})")
    } else {
        error.to_string()
    }
}

fn save(host: &dyn Host, task: &Task, payload: Payload, now: i64) -> Result<String, String> {
    backup::save(host, &Backup::of(task, payload, now)).map_err(|e| tf!("sauvegarde impossible, rien n'a été supprimé : {e}", "backup failed, nothing was deleted: {e}"))
}

// ---------------------------------------------------------------------------------------------------------------- cron

/// Une ligne sans sa fin de ligne, comme la voit `str::lines`.
fn bare(line: &str) -> &str {
    let line = line.strip_suffix('\n').unwrap_or(line);
    line.strip_suffix('\r').unwrap_or(line)
}

pub fn occurrences(text: &str, raw: &str) -> usize {
    text.lines().filter(|l| *l == raw).count()
}

/// Le texte de la table une fois la ligne changée, et le numéro de cette ligne ; tout le reste est rendu à l'octet près.
pub fn edit_table(text: &str, raw: &str, nth: usize, change: Change) -> Option<(String, usize)> {
    let mut out = String::with_capacity(text.len() + OFF.len());
    let (mut seen, mut found) = (0, None);
    for (index, line) in text.split_inclusive('\n').enumerate() {
        if bare(line) != raw {
            out.push_str(line);
            continue;
        }
        if seen == nth {
            found = Some(index);
            match change {
                Change::Disable => {
                    out.push_str(OFF);
                    out.push_str(line);
                }
                Change::Enable => out.push_str(line.trim_start().strip_prefix(OFF)?),
                Change::Delete => {}
            }
        } else {
            out.push_str(line);
        }
        seen += 1;
    }
    found.map(|index| (out, index))
}

/// Remet une ligne à son ancien numéro (ou à la fin si la table a raccourci).
pub fn insert_line(text: &str, raw: &str, index: usize) -> String {
    let mut lines: Vec<String> = text.split_inclusive('\n').map(str::to_string).collect();
    if let Some(last) = lines.last_mut().filter(|l| !l.ends_with('\n')) {
        last.push('\n');
    }
    lines.insert(index.min(lines.len()), format!("{raw}\n"));
    lines.concat()
}

/// Une table cron que l'on relit et réécrit : un fichier du système, ou la table d'un utilisateur.
enum Table<'a> {
    File(&'a str),
    User(&'a str),
}

impl<'a> Table<'a> {
    fn of(handle: &'a Handle) -> Option<(Table<'a>, &'a str, usize)> {
        match handle {
            Handle::CronFile { path, raw, nth } => Some((Table::File(path), raw, *nth)),
            Handle::CronUser { user, raw, nth } => Some((Table::User(user), raw, *nth)),
            _ => None,
        }
    }

    /// `-u nom` seulement pour la table d'un autre : cette option est réservée à l'administrateur.
    fn crontab(host: &dyn Host, user: &str, last: &str, stdin: &str) -> Result<String, String> {
        let mine = host.user().as_deref() == Some(user);
        let args: Vec<&str> = if mine { vec![last] } else { vec!["-u", user, last] };
        host.change("crontab", &args, &[("LC_ALL", "C")], stdin)
    }

    fn read(&self, host: &dyn Host) -> Result<String, String> {
        match self {
            Table::File(path) => String::from_utf8(host.read_exact(path)?).map_err(|_| tr("fichier qui n'est pas en UTF-8 : modifiez-le à la main", "file is not UTF-8: change it by hand").into()),
            Table::User(user) => match Self::crontab(host, user, "-l", "") {
                Err(error) if error.contains("no crontab for") => Ok(String::new()),
                other => other,
            },
        }
    }

    fn write(&self, host: &dyn Host, text: &str) -> Done {
        match self {
            Table::File(path) => host.replace(path, text.as_bytes()),
            Table::User(user) => Self::crontab(host, user, "-", text).map(|_| ()),
        }
    }
}

fn cron(host: &dyn Host, task: &Task, handle: &Handle, change: Change, now: i64) -> Done {
    let Some((table, raw, nth)) = Table::of(handle) else { return Err(String::new()) };
    let text = table.read(host)?;
    let (edited, line) = edit_table(&text, raw, nth, change).ok_or_else(|| tr("la ligne a changé entre-temps, actualisez la liste", "the line has changed in the meantime, refresh the list").to_string())?;
    let saved = match change {
        Change::Delete => Some(save(host, task, Payload::Line { index: line }, now)?),
        _ => None,
    };
    let done = table.write(host, &edited).and_then(|()| {
        // La commande crontab peut ajouter ou retirer un en-tête : on ne compare que la ligne visée.
        let after = table.read(host)?;
        (occurrences(&after, raw) + 1 == occurrences(&text, raw)).then_some(()).ok_or_else(|| tr("la table relue ne montre pas le changement", "the table read back does not show the change").to_string())
    });
    drop_backup_on_failure(host, saved, done)
}

fn drop_backup_on_failure(host: &dyn Host, saved: Option<String>, done: Done) -> Done {
    if let (Some(file), Err(_)) = (saved, &done) {
        backup::forget(host, &file);
    }
    done
}

// ------------------------------------------------------------------------------------------------- scripts périodiques

fn script(host: &dyn Host, task: &Task, path: &str, change: Change, now: i64) -> Done {
    let mode = host.mode(path)?;
    match change {
        Change::Disable => host.set_mode(path, mode & !0o111),
        // Exécutable pour ceux qui peuvent déjà le lire, comme `chmod +x` après un `chmod -x`.
        Change::Enable => host.set_mode(path, mode | ((mode & 0o444) >> 2)),
        Change::Delete => {
            let saved = save(host, task, Payload::file(&host.read_exact(path)?, mode), now)?;
            drop_backup_on_failure(host, Some(saved), host.remove(path))
        }
    }
}

// ------------------------------------------------------------------------------------------------------------- systemd

struct Systemctl<'a> {
    host: &'a dyn Host,
    user: bool,
}

impl Systemctl<'_> {
    fn call(&self, args: &[&str]) -> Result<String, String> {
        let all: Vec<&str> = self.user.then_some("--user").into_iter().chain(args.iter().copied()).collect();
        self.host.change("systemctl", &all, &[("LC_ALL", "C")], "")
    }

    /// Réponse de `is-enabled` : elle est écrite sur la sortie même quand la commande « échoue » (unité désactivée).
    fn state(&self, unit: &str) -> String {
        let answer = self.call(&["is-enabled", unit]);
        answer.unwrap_or_else(|text| text).lines().next().unwrap_or_default().trim().to_string()
    }
}

/// Dossier où l'administrateur ou l'utilisateur écrit ses propres unités ; ailleurs, les fichiers appartiennent à un paquet.
fn own_unit(host: &dyn Host, file: &str) -> bool {
    let home = host.home().map(|h| format!("{h}/.config/systemd/user/"));
    file.starts_with("/etc/systemd/system/") || home.is_some_and(|h| file.starts_with(&h))
}

fn timer(host: &dyn Host, task: &Task, systemctl: &Systemctl, unit: &str, file: &str, change: Change, now: i64) -> Done {
    if change == Change::Delete {
        return delete_timer(host, task, systemctl, unit, file, now);
    }
    let state = systemctl.state(unit);
    if matches!(state.as_str(), "static" | "indirect" | "generated" | "transient" | "alias") {
        return Err(tf!("cette minuterie n'a pas d'interrupteur (état systemd « {state} ») : c'est une autre unité qui la lance", "this timer has no switch (systemd state “{state}”): another unit starts it"));
    }
    let (verb, wanted) = if change == Change::Enable { ("enable", true) } else { ("disable", false) };
    systemctl.call(&[verb, "--now", unit])?;
    let state = systemctl.state(unit);
    if state.starts_with("enabled") == wanted {
        Ok(())
    } else {
        Err(tf!("systemd répond toujours « {state} » après le changement", "systemd still answers “{state}” after the change"))
    }
}

fn delete_timer(host: &dyn Host, task: &Task, systemctl: &Systemctl, unit: &str, file: &str, now: i64) -> Done {
    if !own_unit(host, file) {
        return Err(tf!("{file} vient d'un paquet installé : désactivez la minuterie, ou désinstallez le paquet", "{file} comes from an installed package: disable the timer, or uninstall the package"));
    }
    let (content, mode) = (host.read_exact(file)?, host.mode(file)?);
    let was_enabled = systemctl.state(unit).starts_with("enabled");
    let saved = save(host, task, Payload::Unit { content: backup::encode(&content), mode, enabled: was_enabled }, now)?;
    let done = systemctl.call(&["disable", "--now", unit]).and_then(|_| {
        host.remove(file).inspect_err(|_| {
            // Suppression refusée : la minuterie est remise dans l'état où elle était.
            if was_enabled {
                let _ = systemctl.call(&["enable", "--now", unit]);
            }
        })
    });
    drop_backup_on_failure(host, Some(saved), done)?;
    systemctl.call(&["daemon-reload"]).map(|_| ())
}

// ------------------------------------------------------------------------------------------------------------- Windows

fn windows(host: &dyn Host, task: &Task, path: &str, change: Change, now: i64) -> Done {
    if change != Change::Delete {
        return winsched::change(host, path, if change == Change::Enable { winsched::ENABLE } else { winsched::DISABLE });
    }
    if path.to_lowercase().starts_with("\\microsoft\\") {
        return Err(tr("tâche intégrée à Windows : l'outil la désactive mais ne la supprime pas", "task built into Windows: the tool disables it but does not delete it").into());
    }
    let xml = winsched::export(host, path)?;
    let saved = save(host, task, Payload::Xml { xml }, now)?;
    drop_backup_on_failure(host, Some(saved), winsched::change(host, path, winsched::DELETE))
}

// -------------------------------------------------------------------------------------------------------- restauration

fn restore(host: &dyn Host, file: &str) -> Done {
    let saved = backup::load(host, file)?;
    match (&saved.handle, &saved.payload) {
        (handle @ (Handle::CronFile { .. } | Handle::CronUser { .. }), Payload::Line { index }) => {
            let Some((table, raw, _)) = Table::of(handle) else { return Err(String::new()) };
            let text = table.read(host)?;
            table.write(host, &insert_line(&text, raw, *index))?;
            if occurrences(&table.read(host)?, raw) <= occurrences(&text, raw) {
                return Err(tr("la table relue ne montre pas la tâche restaurée", "the table read back does not show the restored task").into());
            }
        }
        (Handle::Script { path }, Payload::File { content, mode }) => host.create(path, &backup::decode(content)?, *mode)?,
        (Handle::Timer { unit, user, file }, Payload::Unit { content, mode, enabled }) => {
            host.create(file, &backup::decode(content)?, *mode)?;
            let systemctl = Systemctl { host, user: *user };
            systemctl.call(&["daemon-reload"])?;
            if *enabled {
                systemctl.call(&["enable", "--now", unit])?;
            }
        }
        (Handle::Windows { path }, Payload::Xml { xml }) => winsched::register(host, path, xml)?,
        _ => return Err(tr("sauvegarde incohérente", "inconsistent backup").into()),
    }
    backup::forget(host, file);
    Ok(())
}
