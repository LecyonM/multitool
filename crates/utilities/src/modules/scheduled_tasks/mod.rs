//! « Tâches planifiées » : inventaire en lecture seule de ce qui se lance tout seul sur la machine — tâches cron,
//! minuteries systemd, Planificateur de tâches Windows — avec le repérage de celles dont la commande ressemble à une
//! technique de logiciel malveillant (téléchargement exécuté aussitôt, commande encodée, programme lancé depuis un dossier
//! temporaire…). Lancer l'outil ne modifie rien ; une tâche cochée peut ensuite être désactivée, réactivée, supprimée (avec une
//! sauvegarde) ou restaurée, après confirmation.
//!
//! - `cron.rs` : `/etc/crontab`, `/etc/cron.d`, tables des utilisateurs, `cron.daily` et consorts ;
//! - `systemd.rs` : unités `*.timer` et services qu'elles lancent ;
//! - `winsched.rs` : définitions XML exportées par PowerShell ;
//! - `launchd.rs` : démons et agents de macOS, lus avec `plist.rs` ;
//! - `cmdline.rs` : lecture d'une ligne de commande (programme réellement lancé) ;
//! - `change.rs` : les changements demandés par l'utilisateur ; `backup.rs` : les tâches supprimées, restaurables ;
//! - `suspicion.rs` : les règles de repérage ; `view.rs` : l'affichage ; `host.rs` : l'accès au système (réel ou simulé).

mod backup;
mod change;
mod cmdline;
mod cron;
mod host;
mod launchd;
mod plist;
#[cfg(any(test, feature = "uninstaller-fixture"))]
mod simulated;
mod suspicion;
mod systemd;
mod task;
mod view;
mod winsched;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_change;
#[cfg(test)]
mod tests_launchd;

use multitool_core::i18n::tr;
use multitool_core::tf;
use multitool_core::{Field, Input, Output, ProgressUpdate, Registry, Utility, UtilityError, UtilityInfo};
use serde_json::json;

use change::{Change, Handle};
use host::{FsHost, Host};
use task::{Inventory, Task};
use view::Options;

pub fn register(registry: &mut Registry) {
    registry.register(Box::new(ScheduledTasks { host: current() }));
}

/// Le système réel, ou — pour les tests de bout en bout — un dossier qui en tient lieu.
fn current() -> Box<dyn Host> {
    #[cfg(feature = "uninstaller-fixture")]
    if let Some(dir) = std::env::var_os("MULTITOOL_TASKS_FIXTURE") {
        return Box::new(FsHost::fixture(std::path::PathBuf::from(dir)));
    }
    Box::new(FsHost::real())
}

pub struct ScheduledTasks {
    host: Box<dyn Host>,
}

/// Tout lire : cron, minuteries systemd, Planificateur Windows. Une source absente de cette machine est simplement ignorée.
fn collect(host: &dyn Host) -> Inventory {
    let mut inventory = Inventory::default();
    cron::collect(host, &mut inventory);
    systemd::collect(host, &mut inventory);
    winsched::collect(host, &mut inventory);
    launchd::collect(host, &mut inventory);
    inventory
}

impl ScheduledTasks {
    fn listing(&self, input: &Input, report: Option<String>) -> Output {
        let host = self.host.as_ref();
        let options = Options { hide_builtin: input.bool("hide_builtin"), only_flagged: input.bool("only_flagged"), search: input.string("search") };
        let deleted = if input.bool("show_deleted") { backup::list(host) } else { Vec::new() };
        view::output(host.os(), collect(host), deleted, &options, report)
    }

    /// Applique le changement aux tâches cochées et raconte ce qui s'est passé. Les tâches sont relues d'abord : une ligne qui a
    /// changé depuis l'affichage n'est pas touchée.
    fn apply(&self, change: Change, keys: &[String], progress: &dyn Fn(ProgressUpdate)) -> String {
        progress(ProgressUpdate::indeterminate(tr("Relecture des tâches…", "Reading the tasks again…")));
        let host = self.host.as_ref();
        let mut known = collect(host).tasks;
        known.extend(backup::list(host));
        let mut picked: Vec<&Task> = known.iter().filter(|t| t.handle.as_ref().is_some_and(|h| keys.contains(&h.key()))).collect();
        let missing = keys.len().saturating_sub(picked.len());
        picked.sort_by_key(|t| std::cmp::Reverse(t.handle.as_ref().map_or(0, Handle::rank)));
        let (mut done, mut failures) = (0, Vec::new());
        for (index, task) in picked.iter().enumerate() {
            progress(ProgressUpdate::new(index as f64 / picked.len() as f64, task.name.clone()));
            match change::apply(host, task, change, unix_now()) {
                Ok(()) => done += 1,
                Err(error) => failures.push(tf!("{} : {error}", "{}: {error}", task.name)),
            }
        }
        if missing > 0 {
            failures.push(tf!("{missing} tâche(s) disparue(s) ou modifiée(s) depuis l'affichage", "{missing} task(s) gone or changed since they were displayed"));
        }
        view::report(change, done, &failures)
    }
}

fn unix_now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64)
}

impl Utility for ScheduledTasks {
    fn info(&self) -> UtilityInfo {
        UtilityInfo::new(
            "scheduled_tasks",
            tr("Tâches planifiées", "Scheduled tasks"),
            tr(
                "Liste ce qui se lance tout seul sur cette machine (tâches cron, minuteries systemd, Planificateur de tâches Windows, launchd de macOS) et repère celles dont la commande ressemble à une technique de logiciel malveillant. Permet ensuite de désactiver, réactiver ou supprimer (avec sauvegarde) les tâches cochées.",
                "Lists what starts by itself on this machine (cron jobs, systemd timers, Windows Task Scheduler, launchd on macOS) and flags those whose command looks like a malware technique. You can then disable, re-enable or delete (with a backup) the tasks you tick.",
            ),
            "Système",
        )
        .watchable()
        .order(30)
    }

    fn fields(&self) -> Vec<Field> {
        vec![
            Field::checkbox("hide_builtin", tr("Masquer les tâches intégrées à Windows (dossier \\Microsoft) et à macOS (/System/Library) tant que rien ne semble anormal", "Hide the tasks built into Windows (\\Microsoft folder) and macOS (/System/Library) as long as nothing looks abnormal")).default_value(json!(true)),
            Field::checkbox("only_flagged", tr("Montrer seulement les tâches à examiner", "Show only the tasks to examine")).default_value(json!(false)),
            Field::text("search", tr("Filtrer : nom, commande, compte…", "Filter: name, command, account…")).placeholder(tr("ex. : backup, root, powershell", "e.g. backup, root, powershell")).optional(),
            Field::checkbox("show_deleted", tr("Montrer aussi les tâches supprimées ici, pour pouvoir les restaurer", "Also show the tasks deleted here, so that they can be restored")).default_value(json!(false)).advanced(),
        ]
    }

    fn run(&self, input: &Input) -> Result<Output, UtilityError> {
        self.run_with_progress(input, &|_| {})
    }

    fn run_with_progress(&self, input: &Input, progress: &dyn Fn(ProgressUpdate)) -> Result<Output, UtilityError> {
        progress(ProgressUpdate::indeterminate(tr("Lecture des tâches planifiées…", "Reading the scheduled tasks…")));
        Ok(self.listing(input, None))
    }

    fn result_action(&self, action: &str, keys: &[String], _context: &str, input: &Input, progress: &dyn Fn(ProgressUpdate)) -> Result<Output, UtilityError> {
        let change = match action {
            "refresh" => return Ok(self.listing(input, None)),
            "disable" => Change::Disable,
            "enable" => Change::Enable,
            "delete" => Change::Delete,
            other => return Err(UtilityError::NotFound(tf!("action « {other} »", "action “{other}”"))),
        };
        if keys.is_empty() {
            return Err(UtilityError::InvalidInput(tr("Cochez au moins une tâche.", "Tick at least one task.").into()));
        }
        let report = self.apply(change, keys, progress);
        Ok(self.listing(input, Some(report)))
    }
}
