//! Mise en forme : un récapitulatif, puis un tableau des tâches (celles à examiner en premier).

use multitool_core::i18n::tr;
use multitool_core::tf;
use multitool_core::{Grid, Output};

use super::host::Os;
use super::suspicion;
use super::task::{Inventory, Source, Task};

/// Réglages de l'affichage.
pub struct Options {
    /// Windows : cacher les tâches intégrées que rien ne signale.
    pub hide_builtin: bool,
    pub only_flagged: bool,
    /// Texte à retrouver dans le nom, le déclenchement, la commande, le compte ou la source (vide : tout garder).
    pub search: String,
}

/// Une tâche et ce que l'examen en dit.
pub struct Row {
    pub task: Task,
    pub reasons: Vec<String>,
    pub builtin: bool,
}

pub fn analyse(tasks: Vec<Task>) -> Vec<Row> {
    tasks
        .into_iter()
        .map(|task| {
            let reasons = suspicion::examine(&task);
            let builtin = reasons.is_empty() && suspicion::is_builtin(&task);
            Row { task, reasons, builtin }
        })
        .collect()
}

fn state_label(enabled: Option<bool>) -> &'static str {
    match enabled {
        Some(true) => tr("Actif", "Enabled"),
        Some(false) => tr("Désactivé", "Disabled"),
        None => tr("Inconnu", "Unknown"),
    }
}

/// Texte de la colonne « Remarques » : ce qui est à examiner, puis les remarques sans gravité.
fn remarks(row: &Row) -> String {
    let mut parts = Vec::new();
    if !row.reasons.is_empty() {
        parts.push(format!("{}{}", tr("À examiner : ", "To examine: "), row.reasons.join(tr(" ; ", "; "))));
    }
    parts.extend(row.task.notes.iter().cloned());
    parts.join(" · ")
}

fn matches_search(task: &Task, needle: &str) -> bool {
    if needle.is_empty() {
        return true;
    }
    let haystack = [task.source.label(), &task.name, &task.when, &task.command, &task.account].join("\n").to_lowercase();
    haystack.contains(needle)
}

pub fn output(os: Os, inventory: Inventory, options: &Options) -> Output {
    let Inventory { tasks, read, unreadable } = inventory;
    let mut rows = analyse(tasks);
    let total = rows.len();
    let (mut enabled, mut disabled, mut unknown) = (0, 0, 0);
    for row in &rows {
        match row.task.enabled {
            Some(true) => enabled += 1,
            Some(false) => disabled += 1,
            None => unknown += 1,
        }
    }
    let flagged = rows.iter().filter(|r| !r.reasons.is_empty()).count();
    let hidden = if options.hide_builtin { rows.iter().filter(|r| r.builtin).count() } else { 0 };
    let needle = options.search.trim().to_lowercase();
    rows.retain(|r| !(options.hide_builtin && r.builtin) && (!options.only_flagged || !r.reasons.is_empty()) && matches_search(&r.task, &needle));
    rows.sort_by(|a, b| {
        a.reasons.is_empty().cmp(&b.reasons.is_empty()).then(a.task.source.cmp(&b.task.source)).then_with(|| a.task.name.to_lowercase().cmp(&b.task.name.to_lowercase())).then_with(|| a.task.when.cmp(&b.task.when))
    });

    let mut summary: Vec<(String, String)> = vec![(tr("Système", "System").into(), os.label().into())];
    let sources: Vec<&str> = read.iter().map(|s| s.label()).collect();
    summary.push((tr("Sources lues", "Sources read").into(), if sources.is_empty() { tr("aucune", "none").into() } else { sources.join(", ") }));
    summary.push((tr("Tâches trouvées", "Tasks found").into(), total.to_string()));
    if total > 0 {
        summary.push((
            tr("État", "State").into(),
            tf!("{enabled} active(s), {disabled} désactivée(s), {unknown} d'état inconnu", "{enabled} enabled, {disabled} disabled, {unknown} of unknown state"),
        ));
    }
    summary.push((tr("À examiner", "To examine").into(), if flagged == 0 { tr("aucune", "none").into() } else { flagged.to_string() }));
    if hidden > 0 {
        summary.push((tr("Masquées", "Hidden").into(), tf!("{hidden} tâche(s) intégrée(s) de Windows, que rien ne signale (décochez l'option pour les voir)", "{hidden} built-in Windows task(s) that nothing flags (untick the option to see them)")));
    }
    if options.only_flagged || !needle.is_empty() {
        summary.push((tr("Affichées", "Shown").into(), rows.len().to_string()));
    }
    for (place, why) in &unreadable {
        summary.push((tr("Non lu", "Not read").into(), format!("{place} — {why}")));
    }

    let mut grid = Grid::new(&[tr("Source", "Source"), tr("Nom", "Name"), tr("Quand", "When"), tr("Commande", "Command"), tr("Compte", "Account"), tr("État", "State"), tr("Remarques", "Remarks")]);
    for row in &rows {
        let t = &row.task;
        grid.push(vec![t.source.label().into(), t.name.clone(), t.when.clone(), t.command.clone(), t.account.clone(), state_label(t.enabled).into(), remarks(row)]);
    }
    Output::table(summary).with_grid(grid).with_text(notes(os, total, flagged, &read.iter().copied().collect::<Vec<_>>()))
}

/// Texte sous le tableau : mise en garde sur les repérages, et ce que l'outil ne lit pas.
fn notes(os: Os, total: usize, flagged: usize, read: &[Source]) -> String {
    let mut lines = Vec::new();
    if total == 0 {
        lines.push(tr("Aucune tâche planifiée trouvée dans les sources lues.", "No scheduled task found in the sources read.").to_string());
    }
    if flagged > 0 {
        lines.push(
            tr(
                "« À examiner » ne prouve rien : la commande de la tâche ressemble à une technique courante des logiciels malveillants, mais beaucoup de tâches légitimes téléchargent ou lancent des scripts. Cherchez qui a créé la tâche avant de la supprimer.",
                "“To examine” proves nothing: the task's command looks like a technique common in malware, but many legitimate tasks download or run scripts. Find out who created the task before deleting it.",
            )
            .to_string(),
        );
    }
    lines.push(
        match os {
            Os::Windows => tr("Lecture seule : rien n'est modifié. Les tâches que votre compte n'a pas le droit de lire sont comptées dans « Non lu ».", "Read-only: nothing is changed. Tasks your account is not allowed to read are listed under “Not read”."),
            Os::Mac => tr("Lecture seule : rien n'est modifié. Sous macOS, seules les tâches cron sont lues, pas celles de launchd.", "Read-only: nothing is changed. On macOS only cron tasks are read, not launchd ones."),
            Os::Linux if read.is_empty() => tr("Lecture seule : rien n'est modifié.", "Read-only: nothing is changed."),
            Os::Linux => tr("Lecture seule : rien n'est modifié. Les tâches « at » et anacron ne sont pas lues.", "Read-only: nothing is changed. “at” jobs and anacron are not read."),
        }
        .to_string(),
    );
    lines.join("\n\n")
}
