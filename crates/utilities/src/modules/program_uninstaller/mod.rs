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
            "Désinstalleur de programmes",
            "Désinstalle un programme, puis cherche et supprime ce qu'il a laissé sur la machine (comme Revo Uninstaller).",
            "Système",
        ).watchable().order(30)
    }

    fn fields(&self) -> Vec<Field> {
        vec![
            Field::select(
                "mode",
                "Que voulez-vous faire ?",
                &[
                    (MODE_INSTALLED, "Choisir un programme installé"),
                    (MODE_UNUSED, "Repérer les programmes rarement utilisés"),
                    (MODE_GHOST, "Chercher les restes d'un programme déjà désinstallé"),
                ],
            )
            .default_value(serde_json::json!(MODE_INSTALLED)),
            Field::text("name", "Nom du programme")
                .placeholder("Filtre de la liste, ou nom du programme déjà désinstallé")
                .optional(),
            Field::select(
                "unused_days",
                "Rarement utilisé = pas lancé depuis (mode « rarement utilisés »)",
                &[("90", "3 mois"), ("180", "6 mois"), ("365", "1 an"), ("730", "2 ans")],
            )
            .default_value(serde_json::json!("180")),
            Field::checkbox("restore_point", "Créer un point de restauration Windows avant de désinstaller (droits administrateur)"),
        ]
    }

    fn run(&self, input: &Input) -> Result<Output, UtilityError> {
        let name = input.string("name").trim().to_string();
        if input.string("mode") == MODE_GHOST {
            if program::normalize(&name).chars().count() < 3 {
                return Err(UtilityError::InvalidInput(
                    "Saisissez le nom du programme déjà désinstallé (3 lettres au moins).".into(),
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
                    progress(ProgressUpdate::indeterminate("Création du point de restauration (peut prendre une minute)…"));
                    let description = format!("Multitool : avant désinstallation de {}", restore_label(&program.name));
                    Some(self.system.create_restore_point(&description).map_err(|reason| {
                        UtilityError::Failed(format!(
                            "Point de restauration impossible : {reason}. Rien n'a été désinstallé ; décochez la case pour désinstaller sans point de restauration."
                        ))
                    })?)
                } else {
                    None
                };
                progress(ProgressUpdate::indeterminate(format!(
                    "Désinstallation de {} en cours : suivez la fenêtre de son désinstalleur…",
                    program.name
                )));
                let report = self
                    .system
                    .run_uninstaller(&program.uninstall_command)
                    .map_err(UtilityError::Failed)?;
                progress(ProgressUpdate::indeterminate("Recherche des restes…"));
                let mut output = self.leftovers_output(&program, Some(report));
                if let Some(note) = restore {
                    output.table.insert(1, multitool_core::Entry { label: "Point de restauration".into(), value: note });
                }
                Ok(output)
            }
            "leftovers" => {
                let program = self.program_by_key(keys)?;
                progress(ProgressUpdate::indeterminate("Recherche des restes…"));
                Ok(self.leftovers_output(&program, None))
            }
            "rescan" => {
                let program = parse_context(context)?;
                progress(ProgressUpdate::indeterminate("Recherche des restes…"));
                Ok(self.leftovers_output(&program, None))
            }
            "delete" => {
                let program = parse_context(context)?;
                if keys.is_empty() {
                    return Err(UtilityError::InvalidInput("Cochez au moins un élément à supprimer.".into()));
                }
                progress(ProgressUpdate::indeterminate("Suppression en cours…"));
                Ok(self.delete_output(&program, keys))
            }
            other => Err(UtilityError::NotFound(format!("action « {other} »"))),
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
        UtilityError::Failed("Le contexte de la sélection est perdu : relancez la recherche.".into())
    })
}

impl ProgramUninstaller {
    /// Retrouve le programme dont la clé de registre est cochée ; exige exactement une ligne cochée et relit
    /// la liste, donc échoue si le programme a disparu entre-temps.
    fn program_by_key(&self, keys: &[String]) -> Result<Program, UtilityError> {
        let [key] = keys else {
            return Err(UtilityError::InvalidInput("Cochez un seul programme.".into()));
        };
        program::installed(self.system.registry())
            .into_iter()
            .find(|p| &p.key == key)
            .ok_or_else(|| {
                UtilityError::Failed("Ce programme n'est plus dans la liste : relancez la recherche.".into())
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
            &format!("Programmes classés du moins au plus utilisé ({} rarement utilisés sur {})", rare, rows.len()),
            &["Nom", "Éditeur", "Taille", "Dernier lancement", "Lancements", "Installé le", "Verdict"],
        );
        selection.empty_message = "Aucun programme ne correspond.".into();
        for (p, last, verdict) in &rows {
            selection.push(
                p.key.clone(),
                vec![
                    p.name.clone(),
                    p.publisher.clone(),
                    if p.size_kb > 0 { format_size(p.size_kb * 1024) } else { String::new() },
                    last.map_or_else(|| "aucun relevé".to_string(), |(at, _)| usage::date_text(at)),
                    last.map_or_else(String::new, |(_, count)| count.to_string()),
                    usage::parse_install_date(&p.install_date).map_or_else(String::new, usage::date_text),
                    verdict.label().to_string(),
                ],
                false,
            );
        }
        selection.actions = vec![
            ResultAction::new("uninstall", "Désinstaller puis chercher les restes")
                .selecting(1, Some(1))
                .confirm("Lancer le désinstalleur de ce programme ? Il s'ouvrira dans sa propre fenêtre ; les restes seront cherchés ensuite."),
            ResultAction::new("leftovers", "Chercher les restes seulement").selecting(1, Some(1)),
        ];
        let mut text = String::from(
            "Estimation d'après le relevé que l'Explorateur de Windows tient des programmes qu'il lance (double-clic, menu Démarrer, barre des tâches). Un programme lancé par un autre programme, par une tâche planifiée ou en ligne de commande n'y figure pas : « aucun lancement relevé » ne veut pas dire « jamais utilisé ». Vérifiez avant de désinstaller ; rien n'est coché.",
        );
        if !reliable {
            text.push_str("
Aucun lancement n'a pu être relevé sur cette machine (relevé désactivé ou vide) : aucun verdict n'est donné.");
        }
        Output::table(vec![
            ("Programmes examinés", rows.len().to_string()),
            ("Seuil « rarement utilisé »", format!("{days} jours sans lancement")),
            ("Rarement utilisés", rare.to_string()),
            ("Espace qu'ils occupent (estimé)", if rare_kb > 0 { format_size(rare_kb * 1024) } else { "inconnu".to_string() }),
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
            &format!("Programmes installés ({})", programs.len()),
            &["Nom", "Éditeur", "Version", "Taille"],
        );
        selection.empty_message = "Aucun programme ne correspond.".into();
        for p in &programs {
            let size = if p.size_kb > 0 { format_size(p.size_kb * 1024) } else { String::new() };
            selection.push(
                p.key.clone(),
                vec![p.name.clone(), p.publisher.clone(), p.version.clone(), size],
                false,
            );
        }
        selection.actions = vec![
            ResultAction::new("uninstall", "Désinstaller puis chercher les restes")
                .selecting(1, Some(1))
                .confirm("Lancer le désinstalleur de ce programme ? Il s'ouvrira dans sa propre fenêtre ; les restes seront cherchés ensuite."),
            ResultAction::new("leftovers", "Chercher les restes seulement").selecting(1, Some(1)),
        ];
        Output::default().with_selection(selection)
    }

    /// Cherche les restes de `program` et les présente dans un tableau cochable ; seuls ceux à correspondance
    /// élevée sont cochés d'office. Le programme est mis en JSON dans le contexte pour les actions suivantes.
    /// `uninstall_report` (compte rendu du désinstalleur) est ajouté au récapitulatif quand on vient de désinstaller.
    fn leftovers_output(&self, program: &Program, uninstall_report: Option<String>) -> Output {
        let found = leftovers::scan(self.system.as_ref(), program);
        let mut selection = Selection::new(
            &format!("Restes de « {} » ({})", program.name, found.len()),
            &["Type", "Emplacement", "Taille", "Correspondance"],
        );
        selection.context = serde_json::to_string(program).unwrap_or_default();
        selection.empty_message = "Aucun reste trouvé : la machine est propre.".into();
        for item in &found {
            let size = if item.kind == Kind::RegistryKey { String::new() } else { format_size(item.size) };
            let confidence = match item.confidence {
                Confidence::High => "Élevée",
                Confidence::Medium => "À vérifier",
            };
            selection.push(
                item.key(),
                vec![item.kind.label().into(), item.location.clone(), size, confidence.into()],
                item.confidence == Confidence::High,
            );
        }
        selection.actions = vec![
            ResultAction::new("delete", "Supprimer définitivement la sélection")
                .danger()
                .selecting(1, None)
                .confirm("Supprimer définitivement {n} élément(s) ? Les fichiers et dossiers ne passent pas par la corbeille et ne pourront pas être récupérés. Les clés de registre sont sauvegardées avant suppression."),
            ResultAction::new("rescan", "Chercher de nouveau"),
        ];
        let high = found.iter().filter(|i| i.confidence == Confidence::High).count();
        let mut text = String::from(
            "Les éléments à correspondance « Élevée » sont cochés d'office ; ceux « À vérifier » ont un nom voisin : regardez-les avant de les cocher.",
        );
        if uninstall_report.is_some() {
            text.push_str("\nSi le désinstalleur s'est relancé à part et n'a pas fini, attendez sa fin puis cliquez sur « Chercher de nouveau ».");
        }
        let mut output = Output::table(vec![
            ("Programme", program.name.clone()),
            ("Restes trouvés", format!("{} ({} à correspondance élevée)", found.len(), high)),
        ]);
        if let Some(report) = uninstall_report {
            output.table.insert(
                1,
                multitool_core::Entry { label: "Désinstallation".into(), value: report },
            );
        }
        output.with_selection(selection).with_text(text)
    }

    /// Supprime les restes cochés (`keys`) avec les garde-fous de `leftovers::delete` et résume ce qui a été
    /// supprimé, refusé (avec la raison), l'espace libéré et l'emplacement de la sauvegarde du registre.
    fn delete_output(&self, program: &Program, keys: &[String]) -> Output {
        let report = leftovers::delete(self.system.as_ref(), program, keys);
        let freed: u64 = report.deleted.iter().map(|(_, size)| size).sum();
        let mut grid = multitool_core::Grid::new(&["Résultat", "Type", "Emplacement"]);
        for (item, _) in &report.deleted {
            grid.push(vec!["Supprimé".into(), item.kind.label().into(), item.location.clone()]);
        }
        for (key, reason) in &report.skipped {
            let location = key.split_once(':').map_or(key.as_str(), |(_, rest)| rest);
            grid.push(vec![format!("Non supprimé : {reason}"), String::new(), location.to_string()]);
        }
        let mut table = vec![
            ("Supprimés".to_string(), report.deleted.len().to_string()),
            ("Non supprimés".to_string(), report.skipped.len().to_string()),
            ("Espace libéré".to_string(), format_size(freed)),
        ];
        if let Some(dir) = &report.backup {
            table.push(("Sauvegarde du registre".to_string(), dir.display().to_string()));
        }
        Output::table(table)
            .with_grid(grid)
            .with_text("Pour revérifier, relancez « Chercher les restes ». Une clé de registre supprimée par erreur se restaure en double-cliquant sur son fichier .reg de sauvegarde.")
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
}
