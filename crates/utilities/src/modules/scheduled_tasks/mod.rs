//! « Tâches planifiées » : inventaire en lecture seule de ce qui se lance tout seul sur la machine — tâches cron,
//! minuteries systemd, Planificateur de tâches Windows — avec le repérage de celles dont la commande ressemble à une
//! technique de logiciel malveillant (téléchargement exécuté aussitôt, commande encodée, programme lancé depuis un dossier
//! temporaire…). Rien n'est jamais modifié, désactivé ni supprimé.
//!
//! - `cron.rs` : `/etc/crontab`, `/etc/cron.d`, tables des utilisateurs, `cron.daily` et consorts ;
//! - `systemd.rs` : unités `*.timer` et services qu'elles lancent ;
//! - `winsched.rs` : définitions XML exportées par PowerShell ;
//! - `cmdline.rs` : lecture d'une ligne de commande (programme réellement lancé) ;
//! - `suspicion.rs` : les règles de repérage ; `view.rs` : l'affichage ; `host.rs` : l'accès au système (réel ou simulé).

mod cmdline;
mod cron;
mod host;
mod suspicion;
mod systemd;
mod task;
mod view;
mod winsched;

#[cfg(test)]
mod tests;

use multitool_core::i18n::tr;
use multitool_core::{Field, Input, Output, ProgressUpdate, Registry, Utility, UtilityError, UtilityInfo};
use serde_json::json;

use host::{FsHost, Host};
use task::Inventory;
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
    inventory
}

impl Utility for ScheduledTasks {
    fn info(&self) -> UtilityInfo {
        UtilityInfo::new(
            "scheduled_tasks",
            tr("Tâches planifiées", "Scheduled tasks"),
            tr(
                "Liste ce qui se lance tout seul sur cette machine (tâches cron, minuteries systemd, Planificateur de tâches Windows) et repère celles dont la commande ressemble à une technique de logiciel malveillant. Lecture seule : rien n'est modifié.",
                "Lists what starts by itself on this machine (cron jobs, systemd timers, Windows Task Scheduler) and flags those whose command looks like a malware technique. Read-only: nothing is changed.",
            ),
            "Système",
        )
        .watchable()
        .order(30)
    }

    fn fields(&self) -> Vec<Field> {
        vec![
            Field::checkbox("hide_builtin", tr("Windows : masquer les tâches intégrées (dossier \\Microsoft) tant que rien ne semble anormal", "Windows: hide built-in tasks (\\Microsoft folder) as long as nothing looks abnormal")).default_value(json!(true)),
            Field::checkbox("only_flagged", tr("Montrer seulement les tâches à examiner", "Show only the tasks to examine")).default_value(json!(false)),
            Field::text("search", tr("Filtrer : nom, commande, compte…", "Filter: name, command, account…")).placeholder(tr("ex. : backup, root, powershell", "e.g. backup, root, powershell")).optional(),
        ]
    }

    fn run(&self, input: &Input) -> Result<Output, UtilityError> {
        self.run_with_progress(input, &|_| {})
    }

    fn run_with_progress(&self, input: &Input, progress: &dyn Fn(ProgressUpdate)) -> Result<Output, UtilityError> {
        progress(ProgressUpdate::indeterminate(tr("Lecture des tâches planifiées…", "Reading the scheduled tasks…")));
        let options = Options { hide_builtin: input.bool("hide_builtin"), only_flagged: input.bool("only_flagged"), search: input.string("search") };
        Ok(view::output(self.host.os(), collect(self.host.as_ref()), &options))
    }
}
