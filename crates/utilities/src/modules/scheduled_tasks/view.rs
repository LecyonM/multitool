//! Mise en forme : un récapitulatif, puis un tableau des tâches (celles à examiner en premier).

use multitool_core::i18n::tr;
use multitool_core::tf;
use multitool_core::{Output, ResultAction, Selection};

use super::change::{Change, Handle};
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

fn state_label(task: &Task) -> &'static str {
    if matches!(task.handle, Some(Handle::Deleted { .. })) {
        return tr("Supprimée", "Deleted");
    }
    match task.enabled {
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

/// Rappel affiché dans la confirmation quand une tâche sensible est cochée.
fn warning(task: &Task) -> String {
    let name = &task.name;
    if matches!(task.handle, Some(Handle::Deleted { .. })) {
        String::new()
    } else if name.to_lowercase().starts_with("\\microsoft\\") {
        tf!("{name} : tâche intégrée à Windows, qui peut en avoir besoin (mises à jour, sécurité, entretien).", "{name}: task built into Windows, which may need it (updates, security, maintenance).")
    } else if task.privileged {
        tf!("{name} : lancée avec tous les droits, le système ou un service peut en dépendre.", "{name}: runs with full rights, the system or a service may depend on it.")
    } else {
        String::new()
    }
}

/// Compte rendu d'une action.
pub fn report(change: Change, done: usize, failures: &[String]) -> String {
    let mut text = match change {
        Change::Disable => tf!("{done} tâche(s) désactivée(s).", "{done} task(s) disabled."),
        Change::Enable => tf!("{done} tâche(s) réactivée(s) ou restaurée(s).", "{done} task(s) re-enabled or restored."),
        Change::Delete => tf!("{done} tâche(s) supprimée(s).", "{done} task(s) deleted."),
    };
    if change == Change::Delete && done > 0 {
        text.push_str(tr(
            " Une sauvegarde est gardée : cochez « Montrer aussi les tâches supprimées ici » (options facultatives), puis « Réactiver ou restaurer ».",
            " A backup is kept: tick “Also show the tasks deleted here” (optional settings), then “Re-enable or restore”.",
        ));
    }
    if !failures.is_empty() {
        text.push_str(&tf!("\nNon modifiées : {}", "\nNot changed: {}", failures.join(tr(" ; ", "; "))));
    }
    text
}

fn actions() -> Vec<ResultAction> {
    vec![
        ResultAction::new("disable", tr("Désactiver", "Disable")).selecting(1, None).confirm(tr("Désactiver {n} tâche(s) ? Elles ne se lanceront plus, mais restent en place : vous pourrez les réactiver.", "Disable {n} task(s)? They will no longer start but stay in place: you can re-enable them.")),
        ResultAction::new("enable", tr("Réactiver ou restaurer", "Re-enable or restore")).selecting(1, None),
        ResultAction::new("delete", tr("Supprimer", "Delete")).danger().selecting(1, None).confirm(tr("Supprimer {n} tâche(s) du système ? Multitool en garde une sauvegarde pour pouvoir les restaurer.", "Delete {n} task(s) from the system? Multitool keeps a backup so that they can be restored.")),
        ResultAction::new("refresh", tr("Actualiser", "Refresh")),
    ]
}

/// `deleted` : tâches supprimées par l'outil et encore restaurables, ajoutées à la fin du tableau sans être comptées.
pub fn output(os: Os, inventory: Inventory, deleted: Vec<Task>, options: &Options, report: Option<String>) -> Output {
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
    let restorable = deleted.len();
    rows.extend(analyse(deleted));
    rows.retain(|r| !(options.hide_builtin && r.builtin) && (!options.only_flagged || !r.reasons.is_empty()) && matches_search(&r.task, &needle));
    rows.sort_by(|a, b| {
        let gone = |r: &Row| matches!(r.task.handle, Some(Handle::Deleted { .. }));
        gone(a).cmp(&gone(b)).then(a.reasons.is_empty().cmp(&b.reasons.is_empty())).then(a.task.source.cmp(&b.task.source)).then_with(|| a.task.name.to_lowercase().cmp(&b.task.name.to_lowercase())).then_with(|| a.task.when.cmp(&b.task.when))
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
    if restorable > 0 {
        summary.push((tr("Supprimées ici, restaurables", "Deleted here, restorable").into(), restorable.to_string()));
    }
    if hidden > 0 {
        summary.push((tr("Masquées", "Hidden").into(), tf!("{hidden} tâche(s) intégrée(s) au système, que rien ne signale (décochez l'option pour les voir)", "{hidden} task(s) built into the system that nothing flags (untick the option to see them)")));
    }
    if options.only_flagged || !needle.is_empty() {
        summary.push((tr("Affichées", "Shown").into(), rows.len().to_string()));
    }
    for (place, why) in &unreadable {
        summary.push((tr("Non lu", "Not read").into(), format!("{place} — {why}")));
    }

    let mut selection = Selection::new(tr("Tâches", "Tasks"), &[tr("Source", "Source"), tr("Nom", "Name"), tr("Quand", "When"), tr("Commande", "Command"), tr("Compte", "Account"), tr("État", "State"), tr("Remarques", "Remarks")]);
    for row in &rows {
        let t = &row.task;
        let cells = vec![t.source.label().into(), t.name.clone(), t.when.clone(), t.command.clone(), t.account.clone(), state_label(t).into(), remarks(row)];
        selection.push_warned(t.handle.as_ref().map(Handle::key).unwrap_or_default(), cells, false, &warning(t));
    }
    selection.empty_message = tr("Aucune tâche à afficher.", "No task to show.").into();
    selection.actions = actions();
    let notes = notes(os, total, flagged, &read.iter().copied().collect::<Vec<_>>());
    let text = report.map_or(notes.clone(), |r| format!("{r}\n\n{notes}"));
    Output::table(summary).with_selection(selection).with_text(text)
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
            Os::Windows => tr("Rien n'est modifié tant que vous ne cliquez pas sur un bouton du tableau. Les tâches que votre compte n'a pas le droit de lire sont comptées dans « Non lu ».", "Nothing is changed until you click a button of the table. Tasks your account is not allowed to read are listed under “Not read”."),
            Os::Mac => tr("Rien n'est modifié tant que vous ne cliquez pas sur un bouton du tableau. Les tâches de launchd sont lues mais pas modifiées ici, et celles des autres utilisateurs ne sont pas lues.", "Nothing is changed until you click a button of the table. launchd tasks are read but not changed here, and those of the other users are not read."),
            Os::Linux if read.is_empty() => tr("Rien n'est modifié tant que vous ne cliquez pas sur un bouton du tableau.", "Nothing is changed until you click a button of the table."),
            Os::Linux => tr("Rien n'est modifié tant que vous ne cliquez pas sur un bouton du tableau. Les tâches « at » et anacron ne sont pas lues.", "Nothing is changed until you click a button of the table. “at” jobs and anacron are not read."),
        }
        .to_string(),
    );
    lines.join("\n\n")
}
