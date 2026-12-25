//! Désinstalleur de programmes (comme Revo Uninstaller) : désinstalle un programme avec son propre
//! désinstalleur, puis cherche ce qu'il a laissé (dossiers, fichiers, clés de registre) et propose de
//! tout supprimer définitivement.
//!
//! - `program.rs` : liste des programmes installés et rapprochement de noms ;
//! - `leftovers.rs` : recherche des restes et suppression avec garde-fous ;
//! - `usage.rs` : « programmes rarement utilisés » (dernier lancement estimé d'après UserAssist, sans accès au système) ;
//! - `system.rs` : registre, dossiers, désinstalleur, lancements relevés et point de restauration, derrière une
//!   interface (vrai système sous Windows, faux système pour les tests).
//!
//! Sur Linux et macOS l'utilitaire n'est pas proposé (il n'y a pas de registre).

mod leftovers;
mod program;
mod system;
mod usage;

use multitool_core::i18n::tr;
use multitool_core::tf;
use multitool_core::{
    format_size, Field, Input, Output, ProgressUpdate, Registry, ResultAction, Selection, Utility,
    UtilityError, UtilityInfo,
};

use leftovers::{Confidence, Kind};
use program::Program;
use system::System;

/// Enregistre l'utilitaire seulement si une implémentation du système existe (Windows) ; sinon il n'apparaît pas.
pub fn register(registry: &mut Registry) {
    if let Some(system) = system::current() {
        registry.register(Box::new(ProgramUninstaller { system }));
    }
}

/// Utilitaire de désinstallation ; `system` est le vrai Windows en production et un faux système dans les tests.
pub struct ProgramUninstaller {
    system: Box<dyn System>,
}

/// Valeur du champ « mode » : choisir un programme dans la liste des programmes installés.
const MODE_INSTALLED: &str = "installed";
/// Valeur du champ « mode » : chercher les restes d'un programme déjà désinstallé, à partir de son seul nom.
const MODE_GHOST: &str = "ghost";
/// Valeur du champ « mode » : classer les programmes installés du moins récemment utilisé au plus récent.
const MODE_UNUSED: &str = "unused";
/// Seuil par défaut de « rarement utilisé », en jours.
const DEFAULT_UNUSED_DAYS: i64 = 180;

impl Utility for ProgramUninstaller {
    fn info(&self) -> UtilityInfo {
        UtilityInfo::new(
            "program_uninstaller",
            tr("Désinstalleur de programmes", "Program uninstaller"),
            tr("Désinstalle un programme, puis cherche et supprime ce qu'il a laissé sur la machine (comme Revo Uninstaller).", "Uninstalls a program, then finds and deletes what it left behind on the machine (like Revo Uninstaller)."),
            "Système",
        ).watchable().order(30)
    }

    fn fields(&self) -> Vec<Field> {
        vec![
            Field::select(
                "mode",
                tr("Que voulez-vous faire ?", "What do you want to do?"),
                &[
                    (MODE_INSTALLED, tr("Choisir un programme installé", "Pick an installed program")),
                    (MODE_UNUSED, tr("Repérer les programmes rarement utilisés", "Find rarely used programs")),
                    (MODE_GHOST, tr("Chercher les restes d'un programme déjà désinstallé", "Look for the leftovers of an already uninstalled program")),
                ],
            )
            .default_value(serde_json::json!(MODE_INSTALLED)),
            Field::text("name", tr("Nom du programme", "Program name"))
                .placeholder(tr("Filtre de la liste, ou nom du programme déjà désinstallé", "List filter, or name of an already uninstalled program"))
                .optional(),
            Field::select(
                "unused_days",
                tr("Rarement utilisé = pas lancé depuis (mode « rarement utilisés »)", "Rarely used = not launched since (“rarely used” mode)"),
                &[("90", tr("3 mois", "3 months")), ("180", tr("6 mois", "6 months")), ("365", tr("1 an", "1 year")), ("730", tr("2 ans", "2 years"))],
            )
            .default_value(serde_json::json!("180")),
            Field::checkbox("restore_point", tr("Créer un point de restauration Windows avant de désinstaller (droits administrateur)", "Create a Windows restore point before uninstalling (administrator rights)")),
        ]
    }

    fn run(&self, input: &Input) -> Result<Output, UtilityError> {
        let name = input.string("name").trim().to_string();
        if input.string("mode") == MODE_GHOST {
            if program::normalize(&name).chars().count() < 3 {
                return Err(UtilityError::InvalidInput(
                    tr("Saisissez le nom du programme déjà désinstallé (3 lettres au moins).", "Enter the name of the already uninstalled program (at least 3 letters).").into(),
                ));
            }
            let ghost = Program {
                name,
                ..Program::default()
            };
            return Ok(self.leftovers_output(&ghost, None));
        }
        if input.string("mode") == MODE_UNUSED {
            let days = input.string("unused_days").parse().unwrap_or(DEFAULT_UNUSED_DAYS).clamp(1, 3650);
            return Ok(self.unused_output(&name, days, now_seconds()));
        }
        Ok(self.programs_output(&name))
    }

    fn result_action(
        &self,
        action: &str,
        keys: &[String],
        context: &str,
        input: &Input,
        progress: &dyn Fn(ProgressUpdate),
    ) -> Result<Output, UtilityError> {
        match action {
            "uninstall" => {
                let program = self.program_by_key(keys)?;
                // Point de restauration d'abord, et on ne désinstalle pas s'il a été demandé et n'a pas pu être créé :
                // l'utilisateur choisit alors, en connaissance de cause, de décocher la case.
                let restore = if input.bool("restore_point") {
                    progress(ProgressUpdate::indeterminate(tr("Création du point de restauration (peut prendre une minute)…", "Creating the restore point (may take a minute)…")));
                    let description = tf!("Multitool : avant désinstallation de {}", "Multitool: before uninstalling {}", restore_label(&program.name));
                    Some(self.system.create_restore_point(&description).map_err(|reason| {
                        UtilityError::Failed(tf!(
                            "Point de restauration impossible : {reason}. Rien n'a été désinstallé ; décochez la case pour désinstaller sans point de restauration.", "Restore point impossible: {reason}. Nothing was uninstalled; untick the box to uninstall without a restore point."
                        ))
                    })?)
                } else {
                    None
                };
                progress(ProgressUpdate::indeterminate(tf!(
                    "Désinstallation de {} en cours : suivez la fenêtre de son désinstalleur…", "Uninstalling {} in progress: follow the window of its uninstaller…",
                    program.name
                )));
                let report = self
                    .system
                    .run_uninstaller(&program.uninstall_command)
                    .map_err(UtilityError::Failed)?;
                progress(ProgressUpdate::indeterminate(tr("Recherche des restes…", "Looking for leftovers…")));
                let mut output = self.leftovers_output(&program, Some(report));
                if let Some(note) = restore {
                    output.table.insert(1, multitool_core::Entry { label: tr("Point de restauration", "Restore point").into(), value: note });
                }
                Ok(output)
            }
            "leftovers" => {
                let program = self.program_by_key(keys)?;
                progress(ProgressUpdate::indeterminate(tr("Recherche des restes…", "Looking for leftovers…")));
                Ok(self.leftovers_output(&program, None))
            }
            "rescan" => {
                let program = parse_context(context)?;
                progress(ProgressUpdate::indeterminate(tr("Recherche des restes…", "Looking for leftovers…")));
                Ok(self.leftovers_output(&program, None))
            }
            "delete" => {
                let program = parse_context(context)?;
                if keys.is_empty() {
                    return Err(UtilityError::InvalidInput(tr("Cochez au moins un élément à supprimer.", "Tick at least one item to delete.").into()));
                }
                progress(ProgressUpdate::indeterminate(tr("Suppression en cours…", "Deleting…")));
                Ok(self.delete_output(&program, keys))
            }
            other => Err(UtilityError::NotFound(tf!("action « {other} »", "action “{other}”"))),
        }
    }
}

/// Un programme du mode « rarement utilisés » : lui-même, son dernier lancement relevé (date, nombre) et son verdict.
type RankedProgram = (Program, Option<(i64, u32)>, usage::Verdict);

/// Secondes depuis 1970.
fn now_seconds() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Nom de programme utilisable dans la description d'un point de restauration : lettres, chiffres et quelques signes,
/// 80 caractères au plus (le reste est écarté plutôt que transmis tel quel à Windows).
fn restore_label(name: &str) -> String {
    name.chars()
        .filter(|c| c.is_alphanumeric() || matches!(c, ' ' | '-' | '_' | '.' | '(' | ')' | '+' | '\''))
        .take(80)
        .collect::<String>()
        .trim()
        .to_string()
}

/// Relit le programme sérialisé en JSON dans le contexte d'une sélection (voir `leftovers_output`).
/// Échoue si le contexte est vide ou corrompu, par exemple après un rechargement de l'interface.
fn parse_context(context: &str) -> Result<Program, UtilityError> {
    serde_json::from_str(context).map_err(|_| {
        UtilityError::Failed(tr("Le contexte de la sélection est perdu : relancez la recherche.", "The context of the selection is lost: run the search again.").into())
    })
}

impl ProgramUninstaller {
    /// Retrouve le programme dont la clé de registre est cochée ; exige exactement une ligne cochée et relit
    /// la liste, donc échoue si le programme a disparu entre-temps.
    fn program_by_key(&self, keys: &[String]) -> Result<Program, UtilityError> {
        let [key] = keys else {
            return Err(UtilityError::InvalidInput(tr("Cochez un seul programme.", "Tick a single program.").into()));
        };
        program::installed(self.system.registry())
            .into_iter()
            .find(|p| &p.key == key)
            .ok_or_else(|| {
                UtilityError::Failed(tr("Ce programme n'est plus dans la liste : relancez la recherche.", "This program is no longer in the list: run the search again.").into())
            })
    }

    /// Programmes installés classés du moins récemment utilisé au plus récent, avec le verdict de chacun. `now` et `days`
    /// sont des paramètres pour que les tests ne dépendent pas de l'horloge. Rien n'est coché : comme partout ici, une
    /// désinstallation reste un geste volontaire.
    fn unused_output(&self, filter: &str, days: i64, now: i64) -> Output {
        let filter = program::normalize(filter);
        let launches = self.system.last_launches();
        // Sans aucun lancement relevé (relevé désactivé, ou machine neuve), « aucun lancement » ne prouve rien.
        let reliable = !launches.is_empty();
        let mut rows: Vec<RankedProgram> = program::installed(self.system.registry())
            .into_iter()
            .filter(|p| filter.is_empty() || program::normalize(&p.name).contains(&filter))
            .map(|p| {
                let last = usage::last_used(&p, &launches);
                let installed = usage::parse_install_date(&p.install_date);
                let verdict = match usage::verdict(last.map(|(at, _)| at), installed, now, days) {
                    usage::Verdict::NeverSeen if !reliable => usage::Verdict::Unknown,
                    other => other,
                };
                (p, last, verdict)
            })
            .collect();
        // D'abord les rarement utilisés (les plus anciens en tête), puis les inconnus, puis les récents.
        let rank = |verdict: usage::Verdict| match verdict {
            usage::Verdict::Rare => 0,
            usage::Verdict::NeverSeen => 1,
            usage::Verdict::Unknown => 2,
            usage::Verdict::Recent => 3,
        };
        rows.sort_by_key(|(p, last, verdict)| {
            (rank(*verdict), last.map_or(i64::MIN, |(at, _)| at), usage::parse_install_date(&p.install_date).unwrap_or(i64::MAX), p.name.to_lowercase())
        });
        let rare = rows.iter().filter(|(_, _, v)| v.is_rarely_used()).count();
        let rare_kb: u64 = rows.iter().filter(|(_, _, v)| v.is_rarely_used()).map(|(p, _, _)| p.size_kb).sum();
        let mut selection = Selection::new(
            &tf!("Programmes classés du moins au plus utilisé ({} rarement utilisés sur {})", "Programs ranked from least to most used ({} rarely used out of {})", rare, rows.len()),
            &[tr("Nom", "Name"), tr("Éditeur", "Publisher"), tr("Taille", "Size"), tr("Dernier lancement", "Last launch"), tr("Lancements", "Launches"), tr("Installé le", "Installed on"), tr("Verdict", "Verdict")],
        );
        selection.empty_message = tr("Aucun programme ne correspond.", "No program matches.").into();
        for (p, last, verdict) in &rows {
            selection.push(
                p.key.clone(),
                vec![
                    p.name.clone(),
                    p.publisher.clone(),
                    if p.size_kb > 0 { format_size(p.size_kb * 1024) } else { String::new() },
                    last.map_or_else(|| tr("aucun relevé", "no record").to_string(), |(at, _)| usage::date_text(at)),
                    last.map_or_else(String::new, |(_, count)| count.to_string()),
                    usage::parse_install_date(&p.install_date).map_or_else(String::new, usage::date_text),
                    verdict.label().to_string(),
                ],
                false,
            );
        }
        selection.actions = vec![
            ResultAction::new("uninstall", tr("Désinstaller puis chercher les restes", "Uninstall, then look for leftovers"))
                .selecting(1, Some(1))
                .confirm(tr("Lancer le désinstalleur de ce programme ? Il s'ouvrira dans sa propre fenêtre ; les restes seront cherchés ensuite.", "Run this program's uninstaller? It will open in its own window; the leftovers will be searched afterwards.")),
            ResultAction::new("leftovers", tr("Chercher les restes seulement", "Look for leftovers only")).selecting(1, Some(1)),
        ];
        let mut text = String::from(
            tr("Estimation d'après le relevé que l'Explorateur de Windows tient des programmes qu'il lance (double-clic, menu Démarrer, barre des tâches). Un programme lancé par un autre programme, par une tâche planifiée ou en ligne de commande n'y figure pas : « aucun lancement relevé » ne veut pas dire « jamais utilisé ». Vérifiez avant de désinstaller ; rien n'est coché.", "Estimate based on the record that Windows Explorer keeps of the programs it launches (double-click, Start menu, taskbar). A program launched by another program, by a scheduled task or from the command line does not appear in it: “no launch recorded” does not mean “never used”. Check before uninstalling; nothing is ticked."),
        );
        if !reliable {
            text.push_str(tr("
Aucun lancement n'a pu être relevé sur cette machine (relevé désactivé ou vide) : aucun verdict n'est donné.", "\nNo launch could be recorded on this machine (record turned off or empty): no verdict is given."));
        }
        Output::table(vec![
            (tr("Programmes examinés", "Programs examined"), rows.len().to_string()),
            (tr("Seuil « rarement utilisé »", "“Rarely used” threshold"), tf!("{days} jours sans lancement", "{days} days without launch")),
            (tr("Rarement utilisés", "Rarely used"), rare.to_string()),
            (tr("Espace qu'ils occupent (estimé)", "Space they take up (estimated)"), if rare_kb > 0 { format_size(rare_kb * 1024) } else { tr("inconnu", "unknown").to_string() }),
        ])
        .with_selection(selection)
        .with_text(text)
    }

    /// Tableau des programmes installés, filtré par `filter` (comparaison sur noms normalisés, vide = tout).
    /// Rien n'est coché au départ : une désinstallation doit rester un geste volontaire.
    fn programs_output(&self, filter: &str) -> Output {
        let filter = program::normalize(filter);
        let programs: Vec<Program> = program::installed(self.system.registry())
            .into_iter()
            .filter(|p| filter.is_empty() || program::normalize(&p.name).contains(&filter))
            .collect();
        let mut selection = Selection::new(
            &tf!("Programmes installés ({})", "Installed programs ({})", programs.len()),
            &[tr("Nom", "Name"), tr("Éditeur", "Publisher"), tr("Version", "Version"), tr("Taille", "Size")],
        );
        selection.empty_message = tr("Aucun programme ne correspond.", "No program matches.").into();
        for p in &programs {
            let size = if p.size_kb > 0 { format_size(p.size_kb * 1024) } else { String::new() };
            selection.push(
                p.key.clone(),
                vec![p.name.clone(), p.publisher.clone(), p.version.clone(), size],
                false,
            );
        }
        selection.actions = vec![
            ResultAction::new("uninstall", tr("Désinstaller puis chercher les restes", "Uninstall, then look for leftovers"))
                .selecting(1, Some(1))
                .confirm(tr("Lancer le désinstalleur de ce programme ? Il s'ouvrira dans sa propre fenêtre ; les restes seront cherchés ensuite.", "Run this program's uninstaller? It will open in its own window; the leftovers will be searched afterwards.")),
            ResultAction::new("leftovers", tr("Chercher les restes seulement", "Look for leftovers only")).selecting(1, Some(1)),
        ];
        Output::default().with_selection(selection)
    }

    /// Cherche les restes de `program` et les présente dans un tableau cochable ; seuls ceux à correspondance
    /// élevée sont cochés d'office. Le programme est mis en JSON dans le contexte pour les actions suivantes.
    /// `uninstall_report` (compte rendu du désinstalleur) est ajouté au récapitulatif quand on vient de désinstaller.
    fn leftovers_output(&self, program: &Program, uninstall_report: Option<String>) -> Output {
        let found = leftovers::scan(self.system.as_ref(), program);
        let mut selection = Selection::new(
            &tf!("Restes de « {} » ({})", "Leftovers of “{}” ({})", program.name, found.len()),
            &[tr("Type", "Type"), tr("Emplacement", "Location"), tr("Taille", "Size"), tr("Correspondance", "Match")],
        );
        selection.context = serde_json::to_string(program).unwrap_or_default();
        selection.empty_message = tr("Aucun reste trouvé : la machine est propre.", "No leftovers found: the machine is clean.").into();
        for item in &found {
            let size = if item.kind == Kind::RegistryKey { String::new() } else { format_size(item.size) };
            let confidence = match item.confidence {
                Confidence::High => tr("Élevée", "High"),
                Confidence::Medium => tr("À vérifier", "To check"),
            };
            selection.push(
                item.key(),
                vec![item.kind.label().into(), item.location.clone(), size, confidence.into()],
                item.confidence == Confidence::High,
            );
        }
        selection.actions = vec![
            ResultAction::new("delete", tr("Supprimer définitivement la sélection", "Permanently delete the selection"))
                .danger()
                .selecting(1, None)
                .confirm(tr("Supprimer définitivement {n} élément(s) ? Les fichiers et dossiers ne passent pas par la corbeille et ne pourront pas être récupérés. Les clés de registre sont sauvegardées avant suppression.", "Permanently delete {n} item(s)? Files and folders do not go through the recycle bin and cannot be recovered. Registry keys are backed up before deletion.")),
            ResultAction::new("rescan", tr("Chercher de nouveau", "Search again")),
        ];
        let high = found.iter().filter(|i| i.confidence == Confidence::High).count();
        let mut text = String::from(
            tr("Les éléments à correspondance « Élevée » sont cochés d'office ; ceux « À vérifier » ont un nom voisin : regardez-les avant de les cocher.", "Items with a “High” match are ticked by default; those marked “To check” have a similar name: look at them before ticking them."),
        );
        if uninstall_report.is_some() {
            text.push_str(tr("\nSi le désinstalleur s'est relancé à part et n'a pas fini, attendez sa fin puis cliquez sur « Chercher de nouveau ».", "\nIf the uninstaller relaunched separately and has not finished, wait for it to finish then click “Search again”."));
        }
        let mut output = Output::table(vec![
            (tr("Programme", "Program"), program.name.clone()),
            (tr("Restes trouvés", "Leftovers found"), tf!("{} ({} à correspondance élevée)", "{} ({} with a high match)", found.len(), high)),
        ]);
        if let Some(report) = uninstall_report {
            output.table.insert(
                1,
                multitool_core::Entry { label: tr("Désinstallation", "Uninstallation").into(), value: report },
            );
        }
        output.with_selection(selection).with_text(text)
    }

    /// Supprime les restes cochés (`keys`) avec les garde-fous de `leftovers::delete` et résume ce qui a été
    /// supprimé, refusé (avec la raison), l'espace libéré et l'emplacement de la sauvegarde du registre.
    fn delete_output(&self, program: &Program, keys: &[String]) -> Output {
        let report = leftovers::delete(self.system.as_ref(), program, keys);
        let freed: u64 = report.deleted.iter().map(|(_, size)| size).sum();
        let mut grid = multitool_core::Grid::new(&[tr("Résultat", "Result"), tr("Type", "Type"), tr("Emplacement", "Location")]);
        for (item, _) in &report.deleted {
            grid.push(vec![tr("Supprimé", "Deleted").into(), item.kind.label().into(), item.location.clone()]);
        }
        for (key, reason) in &report.skipped {
            let location = key.split_once(':').map_or(key.as_str(), |(_, rest)| rest);
            grid.push(vec![tf!("Non supprimé : {reason}", "Not deleted: {reason}"), String::new(), location.to_string()]);
        }
        let mut table = vec![
            (tr("Supprimés", "Deleted").to_string(), report.deleted.len().to_string()),
            (tr("Non supprimés", "Not deleted").to_string(), report.skipped.len().to_string()),
            (tr("Espace libéré", "Space freed").to_string(), format_size(freed)),
        ];
        if let Some(dir) = &report.backup {
            table.push((tr("Sauvegarde du registre", "Registry backup").to_string(), dir.display().to_string()));
        }
        Output::table(table)
            .with_grid(grid)
            .with_text(tr("Pour revérifier, relancez « Chercher les restes ». Une clé de registre supprimée par erreur se restaure en double-cliquant sur son fichier .reg de sauvegarde.", "To check again, run “Look for leftovers only” again. A registry key deleted by mistake can be restored by double-clicking its backup .reg file."))
    }
}

#[cfg(test)]
mod tests {
    use super::system::fake::FakeSystem;
    use super::system::UNINSTALL_ROOTS;
    use super::*;
    use std::fs;

    fn utility(name: &str) -> (ProgramUninstaller, std::path::PathBuf) {
        let base = std::env::temp_dir().join(format!("mt-unins-flow-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let system = FakeSystem::new(base.clone());
        let install = base.join("ProgramFiles/Bar Studio");
        fs::create_dir_all(&install).unwrap();
        fs::write(install.join("bar.exe"), "x").unwrap();
        fs::create_dir_all(base.join("AppData/BarStudio")).unwrap();
        fs::write(base.join("AppData/BarStudio/prefs.ini"), "x").unwrap();
        let key = format!("{}\\BarStudio", UNINSTALL_ROOTS[0]);
        system.fake_registry().add(
            &key,
            &[
                ("DisplayName", "Bar Studio 4.0"),
                ("Publisher", "Barco"),
                ("InstallLocation", &install.to_string_lossy()),
                ("UninstallString", &format!("fixture-uninstall {}|{key}", install.display())),
            ],
        );
        system.fake_registry().add(r"HKCU\SOFTWARE\BarStudio", &[("x", "1")]);
        (ProgramUninstaller { system: Box::new(system) }, base)
    }

    fn silent(_: ProgressUpdate) {}

    #[test]
    fn full_flow_list_uninstall_scan_delete() {
        let (tool, base) = utility("flow");
        let listing = tool.run(&Input::new().with("mode", MODE_INSTALLED)).unwrap();
        let selection = listing.selection.expect("liste");
        assert_eq!(selection.rows.len(), 1);
        assert_eq!(selection.rows[0].cells[0], "Bar Studio 4.0");
        assert!(selection.rows.iter().all(|r| !r.checked));
        let key = selection.rows[0].key.clone();

        // Deux programmes cochés : refusé.
        assert!(tool.result_action("uninstall", &[key.clone(), "autre".into()], "", &Input::new(), &silent).is_err());

        let after = tool.result_action("uninstall", &[key], "", &Input::new(), &silent).unwrap();
        assert!(after.table.iter().any(|e| e.label == "Désinstallation"));
        assert!(!base.join("ProgramFiles/Bar Studio").exists(), "le désinstalleur a fait son travail");
        let leftovers = after.selection.expect("restes");
        assert_eq!(leftovers.rows.len(), 2, "{:?}", leftovers.rows);
        assert!(leftovers.rows.iter().all(|r| r.checked));
        let keys: Vec<String> = leftovers.rows.iter().map(|r| r.key.clone()).collect();

        let done = tool.result_action("delete", &keys, &leftovers.context, &Input::new(), &silent).unwrap();
        assert!(done.table.iter().any(|e| e.label == "Supprimés" && e.value == "2"), "{:?}", done.table);
        assert!(!base.join("AppData/BarStudio").exists());

        let clean = tool.result_action("rescan", &[], &leftovers.context, &Input::new(), &silent).unwrap();
        assert!(clean.selection.unwrap().rows.is_empty());
        let _ = fs::remove_dir_all(base);
    }

    /// Quatre programmes déclarés avec des chemins Windows (le mode « rarement utilisés » ne touche pas aux disques).
    fn usage_tool(name: &str, launches: bool) -> (ProgramUninstaller, std::path::PathBuf) {
        let base = std::env::temp_dir().join(format!("mt-unins-usage-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let system = FakeSystem::new(base.clone());
        let add = |key: &str, display: &str, dir: &str, installed: &str, size: &str| {
            system.fake_registry().add(
                &format!("{}\\{key}", UNINSTALL_ROOTS[0]),
                &[("DisplayName", display), ("InstallLocation", dir), ("InstallDate", installed), ("EstimatedSize", size), ("UninstallString", "x")],
            );
        };
        add("Old", "Vieux Logiciel 1.0", r"C:\Program Files\Vieux Logiciel", "20200101", "2048");
        add("Fresh", "Logiciel Frais", r"C:\Program Files\Logiciel Frais", "20200101", "1024");
        add("Never", "Jamais Lancé", r"C:\Program Files\Jamais Lance", "20200101", "4096");
        add("New", "Tout Neuf", r"C:\Program Files\Tout Neuf", "20300301", "512");
        if launches {
            let day = 86_400;
            system.add_launch(r"C:\Program Files\Vieux Logiciel\vieux.exe", NOW - 400 * day, 7);
            system.add_launch(r"C:\Program Files\Logiciel Frais\frais.exe", NOW - 10 * day, 30);
        }
        (ProgramUninstaller { system: Box::new(system) }, base)
    }

    const NOW: i64 = 1_900_000_000;

    #[test]
    fn rarely_used_programs_are_ranked_judged_and_never_checked() {
        let (tool, base) = usage_tool("rank", true);
        let out = tool.unused_output("", 180, NOW);
        let selection = out.selection.expect("liste");
        let names: Vec<&str> = selection.rows.iter().map(|r| r.cells[0].as_str()).collect();
        assert_eq!(names, ["Vieux Logiciel 1.0", "Jamais Lancé", "Tout Neuf", "Logiciel Frais"], "rare, puis jamais vu, puis inconnu, puis récent");
        let verdicts: Vec<&str> = selection.rows.iter().map(|r| r.cells[6].as_str()).collect();
        assert_eq!(verdicts, ["Rarement utilisé", "Aucun lancement relevé", "Inconnu", "Utilisé récemment"]);
        assert!(selection.rows.iter().all(|r| !r.checked), "rien n'est coché d'avance");
        let old = &selection.rows[0].cells;
        assert_eq!((old[3].as_str(), old[4].as_str(), old[5].as_str()), (usage::date_text(NOW - 400 * 86_400).as_str(), "7", "01/01/2020"));
        assert_eq!(selection.rows[1].cells[3], "aucun relevé");
        assert!(selection.title.contains("2 rarement utilisés sur 4"), "{}", selection.title);
        let value = |label: &str| out.table.iter().find(|e| e.label == label).map(|e| e.value.clone()).unwrap_or_default();
        assert_eq!(value("Rarement utilisés"), "2");
        assert_eq!(value("Espace qu'ils occupent (estimé)"), "6 Mo");
        assert!(selection.actions.iter().any(|a| a.id == "uninstall") && !out.text.contains("aucun verdict"));
        // Un seuil plus large épargne le vieux logiciel (400 jours < 2 ans) ; le filtre par nom marche.
        let wide = tool.unused_output("", 730, NOW);
        assert_eq!(wide.selection.unwrap().rows.iter().filter(|r| r.cells[6] == "Rarement utilisé").count(), 0);
        let filtered = tool.unused_output("frais", 180, NOW).selection.unwrap();
        assert_eq!(filtered.rows.len(), 1);
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn without_any_recorded_launch_nothing_is_concluded() {
        let (tool, base) = usage_tool("blind", false);
        let out = tool.unused_output("", 180, NOW);
        let selection = out.selection.unwrap();
        assert!(selection.rows.iter().all(|r| r.cells[6] == "Inconnu"), "{:?}", selection.rows);
        assert!(out.text.contains("aucun verdict"), "{}", out.text);
        // Le mode passe aussi par `run` avec le seuil choisi dans le formulaire.
        let ran = tool.run(&Input::new().with("mode", MODE_UNUSED).with("unused_days", "365")).unwrap();
        assert!(ran.table.iter().any(|e| e.label == "Seuil « rarement utilisé »" && e.value == "365 jours sans lancement"));
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn the_restore_point_comes_first_and_a_refusal_stops_the_uninstall() {
        let (tool, base) = utility("restore");
        let key = tool.run(&Input::new().with("mode", MODE_INSTALLED)).unwrap().selection.unwrap().rows[0].key.clone();
        // Refusé (protection désactivée…) : rien n'est désinstallé, le message dit quoi faire.
        let (tool2, base2) = utility("restore2");
        let key2 = tool2.run(&Input::new().with("mode", MODE_INSTALLED)).unwrap().selection.unwrap().rows[0].key.clone();
        std::fs::write(base2.join("restore_points_refused"), "1").unwrap();
        let err = tool2
            .result_action("uninstall", &[key2], "", &Input::new().with("restore_point", true), &silent)
            .unwrap_err()
            .to_string();
        assert!(err.contains("Point de restauration impossible") && err.contains("Rien n'a été désinstallé"), "{err}");
        assert!(base2.join("ProgramFiles/Bar Studio").exists(), "le programme est toujours là");
        // Accepté : le point est créé avant le désinstalleur, avec le nom nettoyé, et le compte rendu le dit.
        let done = tool.result_action("uninstall", &[key], "", &Input::new().with("restore_point", true), &silent).unwrap();
        let note = done.table.iter().find(|e| e.label == "Point de restauration").expect("ligne du point de restauration");
        assert!(note.value.contains("Multitool : avant désinstallation de Bar Studio 4.0"), "{}", note.value);
        assert!(!base.join("ProgramFiles/Bar Studio").exists(), "puis le programme est désinstallé");
        let _ = fs::remove_dir_all(base);
        let _ = fs::remove_dir_all(base2);
    }

    #[test]
    fn restore_labels_keep_only_harmless_characters() {
        assert_eq!(restore_label("Foo 2.0 (x64)"), "Foo 2.0 (x64)");
        assert_eq!(restore_label("Évil\"; rm -rf $x `y`"), "Évil rm -rf x y");
        assert_eq!(restore_label(&"a".repeat(200)).chars().count(), 80);
    }

    #[test]
    fn ghost_mode_needs_a_real_name_and_filter_works() {
        let (tool, base) = utility("ghost");
        assert!(tool.run(&Input::new().with("mode", MODE_GHOST).with("name", "ab")).is_err());
        let found = tool.run(&Input::new().with("mode", MODE_GHOST).with("name", "Bar Studio")).unwrap();
        assert!(!found.selection.unwrap().rows.is_empty());
        let none = tool.run(&Input::new().with("mode", MODE_INSTALLED).with("name", "zzz")).unwrap();
        assert!(none.selection.unwrap().rows.is_empty());
        assert!(tool.result_action("delete", &[], "{}", &Input::new(), &silent).is_err());
        assert!(tool.result_action("delete", &["file:/etc".into()], "pas du json", &Input::new(), &silent).is_err());
        let _ = fs::remove_dir_all(base);
    }


    #[test]
    fn the_english_flow_uses_english_labels_actions_and_messages() {
        use multitool_core::{with_lang, Lang};
        with_lang(Lang::En, || {
            let (tool, base) = utility("flow-en");
            let listing = tool.run(&Input::new().with("mode", MODE_INSTALLED)).unwrap();
            let selection = listing.selection.expect("list");
            assert_eq!(selection.title, "Installed programs (1)");
            assert_eq!(selection.columns, ["Name", "Publisher", "Version", "Size"]);
            assert_eq!(selection.empty_message, "No program matches.");
            assert_eq!(selection.actions.iter().map(|a| a.label.as_str()).collect::<Vec<_>>(), ["Uninstall, then look for leftovers", "Look for leftovers only"]);
            let key = selection.rows[0].key.clone();
            let error = tool.result_action("uninstall", &[key.clone(), "other".into()], "", &Input::new(), &silent).unwrap_err().to_string();
            assert!(error.contains("Tick a single program"), "{error}");
            let after = tool.result_action("uninstall", &[key], "", &Input::new(), &silent).unwrap();
            let value = |out: &Output, label: &str| out.table.iter().find(|e| e.label == label).map(|e| e.value.clone());
            assert_eq!(value(&after, "Program").as_deref(), Some("Bar Studio 4.0"));
            assert_eq!(value(&after, "Uninstallation").as_deref(), Some("The program's uninstaller finished (code 0)."));
            assert!(value(&after, "Leftovers found").is_some_and(|v| v.contains("with a high match")), "{:?}", after.table);
            assert!(after.text.contains("“High” match") && after.text.contains("“Search again”"), "{}", after.text);
            let leftovers = after.selection.expect("leftovers");
            assert_eq!(leftovers.columns, ["Type", "Location", "Size", "Match"]);
            assert!(leftovers.title.starts_with("Leftovers of “Bar Studio 4.0”"), "{}", leftovers.title);
            let kinds: Vec<&str> = leftovers.rows.iter().map(|r| r.cells[0].as_str()).collect();
            assert!(kinds.contains(&"Folder") && kinds.contains(&"Registry key"), "{kinds:?}");
            assert!(leftovers.rows.iter().all(|r| r.cells[3] == "High"));
            let delete = leftovers.actions.iter().find(|a| a.id == "delete").unwrap();
            assert_eq!(delete.label, "Permanently delete the selection");
            assert!(delete.confirm.as_deref().is_some_and(|c| c.contains("{n} item(s)") && c.contains("recycle bin")));
            let keys: Vec<String> = leftovers.rows.iter().map(|r| r.key.clone()).collect();
            let done = tool.result_action("delete", &keys, &leftovers.context, &Input::new(), &silent).unwrap();
            assert_eq!(value(&done, "Deleted").as_deref(), Some("2"));
            assert!(done.table.iter().any(|e| e.label == "Registry backup"), "{:?}", done.table);
            let grid = done.grid.expect("result table");
            assert_eq!(grid.columns, ["Result", "Type", "Location"]);
            assert!(grid.rows.iter().all(|r| r[0] == "Deleted"));
            let none = tool.result_action("delete", &[], &leftovers.context, &Input::new(), &silent).unwrap_err().to_string();
            assert!(none.contains("Tick at least one item"), "{none}");
            let lost = tool.result_action("rescan", &[], "garbage", &Input::new(), &silent).unwrap_err().to_string();
            assert!(lost.contains("context of the selection is lost"), "{lost}");
            let short = tool.run(&Input::new().with("mode", MODE_GHOST).with("name", "ab")).unwrap_err().to_string();
            assert!(short.contains("at least 3 letters"), "{short}");
            let _ = fs::remove_dir_all(base);
        });
    }

    #[test]
    fn the_english_usage_ranking_has_english_verdicts_dates_and_notes() {
        use multitool_core::{with_lang, Lang};
        with_lang(Lang::En, || {
            let (tool, base) = usage_tool("rank-en", true);
            let out = tool.unused_output("", 180, NOW);
            let selection = out.selection.expect("list");
            assert_eq!(selection.columns, ["Name", "Publisher", "Size", "Last launch", "Launches", "Installed on", "Verdict"]);
            let verdicts: Vec<&str> = selection.rows.iter().map(|r| r.cells[6].as_str()).collect();
            assert_eq!(verdicts, ["Rarely used", "No launch recorded", "Unknown", "Recently used"]);
            assert_eq!(selection.rows[0].cells[5], "2020-01-01", "ISO date in English");
            assert_eq!(selection.rows[1].cells[3], "no record");
            assert!(selection.title.contains("2 rarely used out of 4"), "{}", selection.title);
            let value = |label: &str| out.table.iter().find(|e| e.label == label).map(|e| e.value.clone()).unwrap_or_default();
            assert_eq!(value("Programs examined"), "4");
            assert_eq!(value("“Rarely used” threshold"), "180 days without launch");
            assert_eq!(value("Space they take up (estimated)"), "6 MB");
            assert!(out.text.contains("does not mean “never used”") && out.text.contains("nothing is ticked"), "{}", out.text);
            let (blind, blind_base) = usage_tool("blind-en", false);
            let text = blind.unused_output("", 180, NOW).text;
            assert!(text.contains("no verdict is given"), "{text}");
            let fields = tool.fields();
            let mode = fields.iter().find(|f| f.id == "mode").unwrap();
            assert_eq!(mode.label, "What do you want to do?");
            let _ = fs::remove_dir_all(base);
            let _ = fs::remove_dir_all(blind_base);
        });
    }
}
