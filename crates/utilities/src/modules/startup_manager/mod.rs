//! « Gestionnaire de démarrage » : liste les programmes lancés à l'ouverture de session et permet
//! de les désactiver ou de les réactiver. Rien n'est jamais supprimé : on ne change qu'un
//! interrupteur (comme le Gestionnaire des tâches de Windows), donc tout est réversible.
//!
//! - `autostart.rs` : Linux, fichiers `.desktop` de `~/.config/autostart` ;
//! - `windows.rs` : Windows, clés `Run` et dossiers Démarrage + valeurs `StartupApproved`.

mod autostart;
#[cfg(windows)]
mod windows;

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
            "Gestionnaire de démarrage",
            "Liste les programmes lancés à l'ouverture de votre session et les désactive ou les réactive. Rien n'est supprimé : chaque changement est réversible.",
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
            other => return Err(UtilityError::NotFound(format!("action « {other} »"))),
        };
        if keys.is_empty() {
            return Err(UtilityError::InvalidInput("Cochez au moins un programme.".into()));
        }
        progress(ProgressUpdate::indeterminate("Modification en cours…"));
        let known = self.backend.entries();
        let (mut done, mut failures) = (0, Vec::new());
        for key in keys {
            let Some(entry) = known.iter().find(|e| &e.id == key) else {
                failures.push("une entrée n'existe plus (actualisez la liste)".to_string());
                continue;
            };
            match self.backend.set_enabled(&entry.id, enable) {
                Ok(()) => done += 1,
                Err(error) => failures.push(format!("{} : {error}", entry.name)),
            }
        }
        let verb = if enable { "activé" } else { "désactivé" };
        let mut report = format!("{done} programme(s) {verb}(s) au démarrage.");
        if !failures.is_empty() {
            report.push_str(&format!("\nNon modifiés : {}", failures.join(" ; ")));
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
            return "Fichier introuvable : entrée orpheline, à désactiver";
        }
    }
    if KEEP.iter().any(|k| hay.contains(k)) {
        "À conserver : sécurité ou matériel"
    } else if OPTIONAL.iter().any(|k| hay.contains(k)) {
        "Souvent inutile au démarrage : peut être lancé à la demande"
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
        let mut selection = Selection::new(
            &format!("Démarrage ({enabled} actif(s) sur {})", entries.len()),
            &["Nom", "État", "Commande", "Origine", "Conseil"],
        );
        selection.empty_message = "Aucun programme ne se lance au démarrage.".into();
        let (mut optional, mut orphan) = (0, 0);
        for e in &entries {
            let tip = advice(&e.name, &e.command);
            if e.enabled && tip.starts_with("Souvent inutile") {
                optional += 1;
            }
            if e.enabled && tip.starts_with("Fichier introuvable") {
                orphan += 1;
            }
            let state = if e.enabled { "Actif" } else { "Désactivé" };
            selection.push(
                e.id.clone(),
                vec![e.name.clone(), state.into(), e.command.clone(), e.origin.clone(), tip.into()],
                false,
            );
        }
        selection.actions = vec![
            ResultAction::new("disable", "Désactiver au démarrage").selecting(1, None),
            ResultAction::new("enable", "Réactiver au démarrage").selecting(1, None),
            ResultAction::new("refresh", "Actualiser"),
        ];
        let mut text = report.unwrap_or_else(|| {
            "Les changements s'appliquent à la prochaine ouverture de session.".into()
        });
        if optional + orphan > 0 {
            text.push_str(&format!(
                "\n{optional} programme(s) actif(s) sont souvent inutiles au démarrage et {orphan} pointent vers un fichier introuvable : voir la colonne « Conseil » (désactiver ralentit moins le démarrage, rien n'est supprimé)."
            ));
        }
        Output::default().with_selection(selection).with_text(text)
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

    #[test]
    fn empty_selection_and_unknown_action_are_refused() {
        let m = manager();
        assert!(matches!(act(&m, "disable", &[]), Err(UtilityError::InvalidInput(_))));
        assert!(matches!(act(&m, "boom", &["a"]), Err(UtilityError::NotFound(_))));
    }
}
