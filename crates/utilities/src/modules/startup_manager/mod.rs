//! « Gestionnaire de démarrage » : liste les programmes lancés à l'ouverture de session et permet
//! de les désactiver ou de les réactiver. Rien n'est jamais supprimé : on ne change qu'un
//! interrupteur (comme le Gestionnaire des tâches de Windows), donc tout est réversible.
//!
//! - `autostart.rs` : Linux, fichiers `.desktop` de `~/.config/autostart` ;
//! - `windows.rs` : Windows, clés `Run` et dossiers Démarrage + valeurs `StartupApproved` ;
//! - `boot.rs` : impact au démarrage (journal de diagnostic de Windows, `systemd-analyze`), sans accès au système.

mod autostart;
mod boot;
#[cfg(windows)]
mod windows;

use multitool_core::i18n::tr;
use multitool_core::tf;
use multitool_core::{
    Field, Input, Output, ProgressUpdate, Registry, ResultAction, Selection, Utility,
    UtilityError, UtilityInfo,
};

pub fn register(registry: &mut Registry) {
    if let Some(backend) = current() {
        registry.register(Box::new(StartupManager { backend }));
    }
}

/// Un programme lancé au démarrage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Identifiant opaque, repris tel quel par `set_enabled`.
    pub id: String,
    pub name: String,
    pub command: String,
    /// D'où vient l'entrée (clé du registre, dossier Démarrage…).
    pub origin: String,
    pub enabled: bool,
}

pub trait Backend: Send + Sync {
    /// Programmes lancés à l'ouverture de session, avec leur état (actif ou désactivé).
    fn entries(&self) -> Vec<Entry>;
    /// Active ou désactive un programme du démarrage sans le supprimer.
    fn set_enabled(&self, id: &str, enabled: bool) -> Result<(), String>;
    /// Ce que le système a mesuré de son dernier démarrage ; par défaut rien (la colonne « Impact » n'apparaît pas).
    fn boot_info(&self) -> boot::BootInfo {
        boot::BootInfo::default()
    }
}

/// Gestionnaire de démarrage du système en cours (registre Windows, dossier `autostart` de Linux) ; `None` s'il n'existe pas ici.
fn current() -> Option<Box<dyn Backend>> {
    #[cfg(feature = "uninstaller-fixture")]
    if let Some(dir) = std::env::var_os("MULTITOOL_STARTUP_FIXTURE") {
        return Some(Box::new(autostart::Autostart::new(
            std::path::PathBuf::from(dir),
            Vec::new(),
        )));
    }
    #[cfg(windows)]
    {
        Some(Box::new(windows::WindowsStartup))
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        autostart::Autostart::for_current_user().map(|a| Box::new(a) as Box<dyn Backend>)
    }
    #[cfg(not(any(windows, all(unix, not(target_os = "macos")))))]
    {
        None
    }
}

pub struct StartupManager {
    backend: Box<dyn Backend>,
}

impl Utility for StartupManager {
    fn info(&self) -> UtilityInfo {
        UtilityInfo::new(
            "startup_manager",
            tr("Gestionnaire de démarrage", "Startup manager"),
            tr("Liste les programmes lancés à l'ouverture de votre session et les désactive ou les réactive. Rien n'est supprimé : chaque changement est réversible.", "Lists the programs launched when your session opens and disables or re-enables them. Nothing is deleted: every change can be reverted."),
            "Système",
        ).watchable().order(20)
    }

    fn fields(&self) -> Vec<Field> {
        Vec::new()
    }

    fn run(&self, _input: &Input) -> Result<Output, UtilityError> {
        Ok(self.list_output(None))
    }

    fn result_action(
        &self,
        action: &str,
        keys: &[String],
        _context: &str,
        _input: &Input,
        progress: &dyn Fn(ProgressUpdate),
    ) -> Result<Output, UtilityError> {
        let enable = match action {
            "refresh" => return Ok(self.list_output(None)),
            "enable" => true,
            "disable" => false,
            other => return Err(UtilityError::NotFound(tf!("action « {other} »", "action “{other}”"))),
        };
        if keys.is_empty() {
            return Err(UtilityError::InvalidInput(tr("Cochez au moins un programme.", "Tick at least one program.").into()));
        }
        progress(ProgressUpdate::indeterminate(tr("Modification en cours…", "Change in progress…")));
        let known = self.backend.entries();
        let (mut done, mut failures) = (0, Vec::new());
        for key in keys {
            let Some(entry) = known.iter().find(|e| &e.id == key) else {
                failures.push(tr("une entrée n'existe plus (actualisez la liste)", "an entry no longer exists (refresh the list)").to_string());
                continue;
            };
            match self.backend.set_enabled(&entry.id, enable) {
                Ok(()) => done += 1,
                Err(error) => failures.push(tf!("{} : {error}", "{}: {error}", entry.name)),
            }
        }
        let verb = if enable { tr("activé", "enabled") } else { tr("désactivé", "disabled") };
        let mut report = tf!("{done} programme(s) {verb}(s) au démarrage.", "{done} program(s) {verb} at startup.");
        if !failures.is_empty() {
            report.push_str(&tf!("\nNon modifiés : {}", "\nNot changed: {}", failures.join(tr(" ; ", "; "))));
        }
        Ok(self.list_output(Some(report)))
    }
}

/// Conseil sur une entrée de démarrage, d'après son nom et sa commande ; `""` quand on n'a rien de particulier à dire.
pub fn advice(name: &str, command: &str) -> &'static str {
    const KEEP: [&str; 12] = ["defender", "securityhealth", "antivirus", "realtek", "nvidia", "intel", "bluetooth", "ctfmon", "touchpad", "synaptics", "windows security", "audio"];
    const OPTIONAL: [&str; 17] = [
        "spotify", "teams", "onedrive", "discord", "steam", "epicgames", "skype", "dropbox", "zoom", "googleupdate", "adobe", "itunes", "java", "update", "updater", "cortana", "whatsapp",
    ];
    let hay = format!("{name} {command}").to_lowercase();
    if let Some(path) = first_path(command) {
        if !path.contains('%') && !path.contains('$') && !std::path::Path::new(&path).exists() {
            return tr("Fichier introuvable : entrée orpheline, à désactiver", "File not found: orphan entry, to disable");
        }
    }
    if KEEP.iter().any(|k| hay.contains(k)) {
        tr("À conserver : sécurité ou matériel", "To keep: security or hardware")
    } else if OPTIONAL.iter().any(|k| hay.contains(k)) {
        tr("Souvent inutile au démarrage : peut être lancé à la demande", "Often unnecessary at startup: can be launched on demand")
    } else {
        ""
    }
}

/// Chemin du programme au début d'une commande (entre guillemets, ou jusqu'à `.exe` / premier espace).
pub fn first_path(command: &str) -> Option<String> {
    let c = command.trim();
    let path = if let Some(rest) = c.strip_prefix('"') {
        rest.split('"').next()?.to_string()
    } else if let Some(end) = c.to_lowercase().find(".exe") {
        c[..end + 4].to_string()
    } else {
        c.split_whitespace().next()?.to_string()
    };
    // Seuls les chemins absolus sont vérifiables ; un nom seul (« firefox ») se trouve via le PATH.
    let absolute = path.starts_with('/') || path.chars().nth(1) == Some(':');
    absolute.then_some(path)
}

impl StartupManager {
    /// Présente les programmes du démarrage dans un tableau à cocher, avec le compte rendu de la dernière action.
    fn list_output(&self, report: Option<String>) -> Output {
        let mut entries = self.backend.entries();
        entries.sort_by_key(|e| e.name.to_lowercase());
        let enabled = entries.iter().filter(|e| e.enabled).count();
        let boot = self.backend.boot_info();
        let mut columns = vec![tr("Nom", "Name"), tr("État", "State"), tr("Commande", "Command"), tr("Origine", "Origin")];
        if boot.measured {
            columns.push(tr("Impact au démarrage", "Startup impact"));
        }
        columns.push(tr("Conseil", "Advice"));
        let mut selection = Selection::new(&tf!("Démarrage ({enabled} actif(s) sur {})", "Startup ({enabled} active out of {})", entries.len()), &columns);
        selection.empty_message = tr("Aucun programme ne se lance au démarrage.", "No program starts at startup.").into();
        let (mut optional, mut orphan) = (0, 0);
        for e in &entries {
            let tip = advice(&e.name, &e.command);
            if e.enabled && tip.starts_with(tr("Souvent inutile", "Often unnecessary")) {
                optional += 1;
            }
            if e.enabled && tip.starts_with(tr("Fichier introuvable", "File not found")) {
                orphan += 1;
            }
            let state = if e.enabled { tr("Actif", "Active") } else { tr("Désactivé", "Disabled") };
            let mut cells = vec![e.name.clone(), state.into(), e.command.clone(), e.origin.clone()];
            if boot.measured {
                cells.push(boot::impact_text(e, &boot));
            }
            cells.push(tip.into());
            selection.push(e.id.clone(), cells, false);
        }
        selection.actions = vec![
            ResultAction::new("disable", tr("Désactiver au démarrage", "Disable at startup")).selecting(1, None),
            ResultAction::new("enable", tr("Réactiver au démarrage", "Re-enable at startup")).selecting(1, None),
            ResultAction::new("refresh", tr("Actualiser", "Refresh")),
        ];
        let mut text = report.unwrap_or_else(|| {
            tr("Les changements s'appliquent à la prochaine ouverture de session.", "Changes apply the next time you sign in.").into()
        });
        if optional + orphan > 0 {
            text.push_str(&tf!(
                "\n{optional} programme(s) actif(s) sont souvent inutiles au démarrage et {orphan} pointent vers un fichier introuvable : voir la colonne « Conseil » (désactiver ralentit moins le démarrage, rien n'est supprimé).", "\n{optional} active program(s) are often unnecessary at startup and {orphan} point to a missing file: see the “Advice” column (disabling slows the startup less, nothing is deleted)."
            ));
        }
        let mut table = Vec::new();
        if let Some(ms) = boot.last_boot_ms {
            table.push((tr("Dernier démarrage mesuré", "Last measured startup").to_string(), boot::seconds_text(ms)));
        }
        if let Some(summary) = &boot.summary {
            table.push((tr("Dernier démarrage du système", "Last system startup").to_string(), summary.clone()));
        }
        if boot.measured {
            let flagged = entries.iter().filter(|e| e.enabled && boot::slow_app_for(e, &boot).is_some()).count();
            table.push((tr("Programmes de démarrage signalés comme lents", "Startup programs reported as slow").to_string(), flagged.to_string()));
            text.push_str(tr("\nColonne « Impact au démarrage » : relevé du journal de diagnostic de Windows (Diagnostics-Performance) ; « aucun ralentissement signalé » veut dire que Windows n'a pas jugé ce programme fautif, pas qu'il ne coûte rien.", "\n“Startup impact” column: read from the Windows diagnostics log (Diagnostics-Performance); “no slowdown reported” means Windows did not judge this program at fault, not that it costs nothing."));
        } else if !boot.note.is_empty() {
            text.push_str(&tf!("\nImpact au démarrage non mesuré : {}", "\nStartup impact not measured: {}", boot.note));
        }
        Output::table(table).with_selection(selection).with_text(text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    struct Memory(Mutex<Vec<Entry>>);

    impl Backend for Memory {
        fn entries(&self) -> Vec<Entry> {
            self.0.lock().unwrap().clone()
        }
        fn set_enabled(&self, id: &str, enabled: bool) -> Result<(), String> {
            if id == "locked" {
                return Err("droits administrateur requis".into());
            }
            let mut list = self.0.lock().unwrap();
            list.iter_mut().find(|e| e.id == id).ok_or("inconnu")?.enabled = enabled;
            Ok(())
        }
    }

    fn entry(id: &str, name: &str, enabled: bool) -> Entry {
        Entry {
            id: id.into(),
            name: name.into(),
            command: format!("{name}.exe"),
            origin: "test".into(),
            enabled,
        }
    }

    fn manager() -> StartupManager {
        StartupManager {
            backend: Box::new(Memory(Mutex::new(vec![
                entry("a", "Zeta", true),
                entry("b", "alpha", true),
                entry("locked", "Système", true),
            ]))),
        }
    }

    fn act(m: &StartupManager, action: &str, keys: &[&str]) -> Result<Output, UtilityError> {
        let keys: Vec<String> = keys.iter().map(|k| (*k).into()).collect();
        m.result_action(action, &keys, "", &Input::default(), &|_| {})
    }

    #[test]
    fn list_is_sorted_and_counts_active_entries() {
        let out = manager().run(&Input::default()).unwrap();
        let sel = out.selection.unwrap();
        assert_eq!(sel.rows[0].cells[0], "alpha");
        assert!(sel.title.contains("3 actif(s) sur 3"));
        assert_eq!(sel.actions.len(), 3);
    }

    #[test]
    fn advice_flags_optional_orphan_and_essential_entries() {
        assert!(advice("Spotify", "\"C:\\Users\\x\\spotify.exe\" --minimized").starts_with("Fichier introuvable"));
        assert_eq!(advice("Spotify", "spotify --minimized"), "Souvent inutile au démarrage : peut être lancé à la demande");
        assert_eq!(advice("Realtek Audio", "RtkNGUI64.exe"), "À conserver : sécurité ou matériel");
        assert_eq!(advice("Mon outil", "mon-outil"), "");
        assert!(advice("Absent", "/chemin/qui/nexiste/pas --x").starts_with("Fichier introuvable"));
        // Un programme qui existe vraiment (le test lui-même), entre guillemets : « /bin/sh » n'existe pas sous Windows.
        let exe = std::env::current_exe().unwrap();
        assert_eq!(advice("Shell", &format!("\"{}\" -c x", exe.display())), "");
        assert_eq!(first_path("\"C:\\A B\\x.exe\" -a").as_deref(), Some("C:\\A B\\x.exe"));
        assert_eq!(first_path("C:\\Prog\\y.exe /s").as_deref(), Some("C:\\Prog\\y.exe"));
        assert_eq!(first_path("firefox"), None);
    }

    #[test]
    fn disable_then_enable_round_trips() {
        let m = manager();
        let out = act(&m, "disable", &["a"]).unwrap();
        let sel = out.selection.unwrap();
        let row = sel.rows.iter().find(|r| r.key == "a").unwrap();
        assert_eq!(row.cells[1], "Désactivé");
        assert!(out.text.contains("1 programme(s) désactivé(s)"));
        let out = act(&m, "enable", &["a"]).unwrap();
        let row = out.selection.unwrap().rows.into_iter().find(|r| r.key == "a").unwrap();
        assert_eq!(row.cells[1], "Actif");
    }

    #[test]
    fn failures_are_reported_without_blocking_the_others() {
        let out = act(&manager(), "disable", &["locked", "b", "ghost"]).unwrap();
        assert!(out.text.contains("1 programme(s) désactivé(s)"));
        assert!(out.text.contains("Système : droits administrateur requis"));
        assert!(out.text.contains("n'existe plus"));
    }

    /// Gestionnaire dont le système a mesuré le démarrage.
    struct Measured(Memory, boot::BootInfo);

    impl Backend for Measured {
        fn entries(&self) -> Vec<Entry> {
            self.0.entries()
        }
        fn set_enabled(&self, id: &str, enabled: bool) -> Result<(), String> {
            self.0.set_enabled(id, enabled)
        }
        fn boot_info(&self) -> boot::BootInfo {
            self.1.clone()
        }
    }

    fn measured(info: boot::BootInfo) -> StartupManager {
        let mut slow = entry("a", "Spotify", true);
        slow.command = r#""C:\Users\x\Spotify\Spotify.exe" --autostart"#.into();
        StartupManager {
            backend: Box::new(Measured(
                Memory(Mutex::new(vec![slow, entry("b", "Calme", true), entry("c", "Éteint", false)])),
                info,
            )),
        }
    }

    #[test]
    fn the_impact_column_appears_only_when_the_system_measured_the_boot() {
        // Sans mesure : les cinq colonnes habituelles, avec la raison si on la connaît.
        let plain = manager().run(&Input::default()).unwrap();
        assert_eq!(plain.selection.as_ref().unwrap().columns.len(), 5);
        assert!(plain.table.is_empty() && !plain.text.contains("non mesuré"));
        let denied = measured(boot::BootInfo { note: "accès refusé.".into(), ..boot::BootInfo::default() }).run(&Input::default()).unwrap();
        assert_eq!(denied.selection.as_ref().unwrap().columns.len(), 5);
        assert!(denied.text.contains("Impact au démarrage non mesuré : accès refusé."), "{}", denied.text);
        // Avec mesure : une colonne « Impact au démarrage » juste avant « Conseil », un résumé et le nombre de programmes lents.
        let info = boot::parse_boot_events(
            r#"[{"Id":100,"Time":"2026-12-20T08:00:00Z","Data":{"BootTime":"45300"}},
                {"Id":101,"Time":"2026-12-20T08:01:00Z","Data":{"Name":"Spotify.exe","FriendlyName":"Spotify","DegradationTime":"6100"}}]"#,
        )
        .unwrap();
        let out = measured(info).run(&Input::default()).unwrap();
        let selection = out.selection.unwrap();
        assert_eq!(selection.columns, ["Nom", "État", "Commande", "Origine", "Impact au démarrage", "Conseil"]);
        let impact = |name: &str| selection.rows.iter().find(|r| r.cells[0] == name).unwrap().cells[4].clone();
        assert_eq!(impact("Spotify"), "Ralentit le démarrage de 6,1 s");
        assert_eq!(impact("Calme"), "Aucun ralentissement signalé");
        assert_eq!(impact("Éteint"), "Désactivé");
        let value = |label: &str| out.table.iter().find(|e| e.label == label).map(|e| e.value.clone());
        assert_eq!(value("Dernier démarrage mesuré").as_deref(), Some("45,3 s"));
        assert_eq!(value("Programmes de démarrage signalés comme lents").as_deref(), Some("1"));
        assert!(out.text.contains("Diagnostics-Performance"));
    }

    #[test]
    fn the_linux_summary_is_a_line_of_the_table_without_a_column() {
        let info = boot::BootInfo { summary: Some("15,6 s".into()), ..boot::BootInfo::default() };
        let out = measured(info).run(&Input::default()).unwrap();
        assert_eq!(out.selection.unwrap().columns.len(), 5);
        assert!(out.table.iter().any(|e| e.label == "Dernier démarrage du système" && e.value == "15,6 s"));
    }

    #[test]
    fn empty_selection_and_unknown_action_are_refused() {
        let m = manager();
        assert!(matches!(act(&m, "disable", &[]), Err(UtilityError::InvalidInput(_))));
        assert!(matches!(act(&m, "boom", &["a"]), Err(UtilityError::NotFound(_))));
    }


    #[test]
    fn english_advice_counts_and_reports_follow_the_language() {
        use multitool_core::i18n::{with_lang, Lang};
        with_lang(Lang::En, || {
            let out = manager().run(&Input::default()).unwrap();
            let sel = out.selection.unwrap();
            assert!(sel.title.contains("3 active out of 3"), "{}", sel.title);
            assert_eq!(sel.columns[1], "State");
            assert_eq!(sel.rows[0].cells[1], "Active");
            let disabled = act(&manager(), "disable", &["a"]).unwrap();
            assert!(disabled.selection.as_ref().unwrap().title.contains("2 active out of 3"));
            assert!(disabled.text.contains("1 program(s) disabled at startup."), "{}", disabled.text);
            assert!(advice("Spotify", "spotify --minimized").starts_with("Often unnecessary"));
            assert!(advice("Absent", "/chemin/qui/nexiste/pas --x").starts_with("File not found"));
            assert!(act(&manager(), "disable", &[]).unwrap_err().to_string().contains("Tick at least one program"));
        });
    }
}
