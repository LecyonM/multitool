//! Désinstalleur de programmes (comme Revo Uninstaller) : désinstalle un programme avec son propre
//! désinstalleur, puis cherche ce qu'il a laissé (dossiers, fichiers, clés de registre) et propose de
//! tout supprimer définitivement.
//!
//! - `program.rs` : liste des programmes installés et rapprochement de noms ;
//! - `leftovers.rs` : recherche des restes et suppression avec garde-fous ;
//! - `system.rs` : registre, dossiers et désinstalleur, derrière une interface (vrai système sous
//!   Windows, faux système pour les tests).
//!
//! Sur Linux et macOS l'utilitaire n'est pas proposé (il n'y a pas de registre).

mod leftovers;
mod program;
mod system;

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
                    (MODE_GHOST, "Chercher les restes d'un programme déjà désinstallé"),
                ],
            )
            .default_value(serde_json::json!(MODE_INSTALLED)),
            Field::text("name", "Nom du programme")
                .placeholder("Filtre de la liste, ou nom du programme déjà désinstallé")
                .optional(),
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
        Ok(self.programs_output(&name))
    }

    fn result_action(
        &self,
        action: &str,
        keys: &[String],
        context: &str,
        _input: &Input,
        progress: &dyn Fn(ProgressUpdate),
    ) -> Result<Output, UtilityError> {
        match action {
            "uninstall" => {
                let program = self.program_by_key(keys)?;
                progress(ProgressUpdate::indeterminate(format!(
                    "Désinstallation de {} en cours : suivez la fenêtre de son désinstalleur…",
                    program.name
                )));
                let report = self
                    .system
                    .run_uninstaller(&program.uninstall_command)
                    .map_err(UtilityError::Failed)?;
                progress(ProgressUpdate::indeterminate("Recherche des restes…"));
                Ok(self.leftovers_output(&program, Some(report)))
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
