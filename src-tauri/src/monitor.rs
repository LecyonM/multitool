//! Surveillance en arrière-plan : relance des outils à intervalle régulier, alertes par notification, icône de la
//! zone de notification.
//!
//! La logique (règles, comparaison de deux relevés, fichier des surveillances) est dans `multitool_core::watch` ; ce
//! module n'en fait que la tâche de fond, les commandes de l'interface, les notifications et l'icône.

use std::panic::AssertUnwindSafe;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use multitool_core::i18n::{tr, with_lang};
use multitool_core::tf;
use multitool_core::watch::{Alert, Cleanup, Rule, Store, Watch};
use multitool_core::{Input, Output, Registry};
use serde::Serialize;
use tauri::menu::{MenuBuilder, MenuItem, MenuItemBuilder};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager, Wry};
use tauri_plugin_notification::NotificationExt;

const TRAY_ID: &str = "main";
const FILE_NAME: &str = "surveillances.json";

pub struct Monitor {
    store: Mutex<Store>,
    file: PathBuf,
    registry: Arc<Registry>,
    /// Réveille la tâche de fond (nouvelle surveillance, « exécuter maintenant »).
    wake: Sender<()>,
    /// Secondes dans une « minute » : 60, sauf dans la version d'essai.
    minute: i64,
    status_item: Mutex<Option<MenuItem<Wry>>>,
    /// Entrées « Ouvrir » et « Quitter » du menu de l'icône, pour les retraduire quand la langue change.
    tray_items: Mutex<Option<(MenuItem<Wry>, MenuItem<Wry>)>>,
    hidden_notice_sent: AtomicBool,
    /// Un nettoyage est en cours (planifié ou à la main) : un second ne démarre pas en même temps.
    cleaning: AtomicBool,
}

/// Une surveillance telle que l'interface la voit.
#[derive(Serialize)]
pub struct WatchRow {
    id: String,
    tool: String,
    title: String,
    label: String,
    every_minutes: u32,
    rule: Rule,
    enabled: bool,
    last_run: Option<i64>,
    last_status: String,
    last_message: String,
}

#[derive(Serialize)]
pub struct WatchView {
    /// Réglage « continuer dans la zone de notification à la fermeture ».
    background: bool,
    /// L'icône de la zone de notification existe en ce moment.
    tray: bool,
    watches: Vec<WatchRow>,
    alerts: Vec<Alert>,
    /// Nettoyage planifié des fichiers temporaires (réglages et dernier résultat), s'il a été réglé un jour.
    cleanup: Option<Cleanup>,
    /// Un nettoyage est en cours.
    cleaning: bool,
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

fn minute_seconds() -> i64 {
    // Seule la version d'essai (essais de bout en bout) peut raccourcir la minute.
    if cfg!(feature = "uninstaller-fixture") {
        if let Some(seconds) = std::env::var("MULTITOOL_WATCH_MINUTE")
            .ok()
            .and_then(|v| v.parse::<i64>().ok())
            .filter(|s| *s > 0)
        {
            return seconds;
        }
    }
    60
}

/// Dossier où se trouve le fichier des surveillances : celui du mode portable, sinon le dossier de données de l'application.
fn data_dir(app: &AppHandle) -> PathBuf {
    if let Some(dir) = std::env::var_os("MULTITOOL_DATA_DIR").filter(|v| !v.is_empty()) {
        return PathBuf::from(dir);
    }
    app.path()
        .app_data_dir()
        .unwrap_or_else(|_| std::env::temp_dir().join("Multitool"))
}

fn lock(store: &Mutex<Store>) -> MutexGuard<'_, Store> {
    store
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Sous Linux, l'icône de la zone de notification passe par `libayatana-appindicator3` (ou `libappindicator3`), chargée
/// à l'exécution ; si elle manque, la créer ferait planter le programme. Ailleurs, rien à vérifier.
fn tray_library_available() -> bool {
    #[cfg(target_os = "linux")]
    {
        ["libayatana-appindicator3.so.1", "libappindicator3.so.1"]
            .iter()
            // SAFETY : on ne fait que charger la bibliothèque (ses initialiseurs sont ceux de GTK, déjà chargé).
            .any(|name| unsafe { libloading::Library::new(name) }.is_ok())
    }
    #[cfg(not(target_os = "linux"))]
    {
        true
    }
}

/// Affiche la fenêtre principale (depuis l'icône de la zone de notification, ou au clic sur une alerte).
pub fn show_window(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
    }
}

impl Monitor {
    /// Charge les surveillances et lance la tâche de fond. À appeler une fois, quand la fenêtre existe.
    pub fn start(app: &AppHandle, registry: Arc<Registry>) -> Arc<Monitor> {
        let file = data_dir(app).join(FILE_NAME);
        let store = Store::load(&file);
        let (wake, receiver) = mpsc::channel();
        let monitor = Arc::new(Monitor {
            store: Mutex::new(store),
            file,
            registry,
            wake,
            minute: minute_seconds(),
            status_item: Mutex::new(None),
            tray_items: Mutex::new(None),
            hidden_notice_sent: AtomicBool::new(false),
            cleaning: AtomicBool::new(false),
        });
        if lock(&monitor.store).background && monitor.build_tray(app).is_err() {
            // Pas de zone de notification (certains bureaux Linux) : on revient au réglage prudent.
            lock(&monitor.store).background = false;
            monitor.save();
        }
        let worker = Arc::clone(&monitor);
        let handle = app.clone();
        let tick = Duration::from_secs((monitor.minute / 12).clamp(1, 5) as u64);
        std::thread::spawn(move || loop {
            worker.run_due(&handle);
            worker.run_cleanup_if_due(&handle);
            match receiver.recv_timeout(tick) {
                Ok(()) | Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => break,
            }
        });
        monitor
    }

    fn save(&self) {
        if let Err(error) = lock(&self.store).save(&self.file) {
            eprintln!(
                "{}",
                tf!(
                    "Surveillances : enregistrement impossible ({error})",
                    "Watches: unable to save ({error})"
                )
            );
        }
    }

    fn changed(&self, app: &AppHandle) {
        self.save();
        self.refresh_tray_status();
        let _ = app.emit("watch-update", ());
    }

    /// Relance les surveillances dont l'heure est venue, l'une après l'autre.
    fn run_due(&self, app: &AppHandle) {
        let due = lock(&self.store).due(now(), self.minute);
        for id in due {
            let job = lock(&self.store)
                .watches
                .iter()
                .find(|w| w.id == id)
                .map(|w| (w.tool.clone(), w.input.clone(), w.language()));
            let Some((tool, input, lang)) = job else {
                continue;
            };
            // Chaque surveillance tourne dans sa langue : ses libellés restent ceux qu'elle compare d'une fois à l'autre.
            let result = with_lang(lang, || self.execute(&tool, &input));
            let alert = lock(&self.store).record(&id, now(), &result);
            self.changed(app);
            if let Some(alert) = alert {
                self.alert(app, &alert);
            }
        }
    }

    /// Nettoyage planifié : si l'heure est venue, vide les emplacements autorisés des fichiers assez anciens.
    fn run_cleanup_if_due(&self, app: &AppHandle) {
        let hours = {
            let store = lock(&self.store);
            if !store.cleanup_due(now()) {
                return;
            }
            store.cleanup.as_ref().map_or(0, |c| c.older_than_hours)
        };
        self.run_cleanup(app, hours);
    }

    /// Nettoie (outil « Nettoyeur de fichiers temporaires », action `clean_scheduled`) et garde le résultat. Un nettoyage
    /// déjà en cours n'est pas doublé.
    fn run_cleanup(&self, app: &AppHandle, hours: u32) {
        if self.cleaning.swap(true, Ordering::SeqCst) {
            return;
        }
        let _ = app.emit("watch-update", ());
        let outcome = std::panic::catch_unwind(AssertUnwindSafe(|| {
            self.registry.result_action(
                "temp_cleaner",
                "clean_scheduled",
                &[],
                &hours.to_string(),
                &Input::new(),
                &|_| {},
            )
        }))
        .map_err(|_| {
            tr(
                "l'outil s'est arrêté de façon inattendue",
                "the tool stopped unexpectedly",
            )
            .to_string()
        })
        .and_then(|result| result.map_err(|error| error.to_string()));
        let (ok, message, deleted) = match outcome {
            Ok(output) => {
                let value = |label: &str| {
                    output
                        .table
                        .iter()
                        .find(|e| e.label == label)
                        .map(|e| e.value.clone())
                        .unwrap_or_default()
                };
                let deleted: u64 = value(tr("Fichiers supprimés", "Files deleted"))
                    .parse()
                    .unwrap_or(0);
                let message = match deleted {
                    0 => tr(
                        "Rien d'assez ancien à supprimer.",
                        "Nothing old enough to delete.",
                    )
                    .to_string(),
                    1 => tf!(
                        "1 fichier supprimé, {} libéré.",
                        "1 file deleted, {} freed.",
                        value(tr("Espace libéré", "Space freed"))
                    ),
                    n => tf!(
                        "{n} fichiers supprimés, {} libérés.",
                        "{n} files deleted, {} freed.",
                        value(tr("Espace libéré", "Space freed"))
                    ),
                };
                (true, message, deleted)
            }
            Err(error) => (
                false,
                tf!("Nettoyage impossible : {error}", "Cleanup failed: {error}"),
                0,
            ),
        };
        {
            let mut store = lock(&self.store);
            store.record_manual_cleanup(now(), self.minute, hours, ok, message.clone());
            if deleted > 0 || !ok {
                let alert = store.add_alert(
                    tr(
                        "Nettoyage des fichiers temporaires",
                        "Temporary files cleanup",
                    ),
                    &message,
                    now(),
                );
                drop(store);
                // Dans l'application seulement : un message par jour sur le bureau serait pesant.
                let _ = app.emit("watch-alert", alert);
            }
        }
        self.cleaning.store(false, Ordering::SeqCst);
        self.changed(app);
    }

    /// Lance l'outil ; un plantage de l'outil devient une erreur ordinaire (il ne doit jamais arrêter la surveillance).
    fn execute(&self, tool: &str, input: &Input) -> Result<Output, String> {
        std::panic::catch_unwind(AssertUnwindSafe(|| self.registry.run(tool, input)))
            .map_err(|_| {
                tr(
                    "l'outil s'est arrêté de façon inattendue",
                    "the tool stopped unexpectedly",
                )
                .to_string()
            })?
            .map_err(|error| error.to_string())
    }

    /// Alerte dans l'application (si elle est au premier plan), sinon par notification du système.
    fn alert(&self, app: &AppHandle, alert: &Alert) {
        let _ = app.emit("watch-alert", alert);
        let in_front = app
            .get_webview_window("main")
            .is_some_and(|w| w.is_visible().unwrap_or(false) && w.is_focused().unwrap_or(false));
        if !in_front {
            let sent = app
                .notification()
                .builder()
                .title(tf!("Multitool : {}", "Multitool: {}", alert.title))
                .body(&alert.message)
                .show();
            if let Err(error) = sent {
                eprintln!(
                    "{}",
                    tf!(
                        "Notification impossible : {error}",
                        "Notification failed: {error}"
                    )
                );
            }
        }
    }

    fn refresh_tray_status(&self) {
        let (active, cleanup) = {
            let store = lock(&self.store);
            (
                store.active(),
                store.cleanup.as_ref().is_some_and(|c| c.enabled),
            )
        };
        if let Some(item) = self.status_item.lock().ok().and_then(|g| g.clone()) {
            let watches = match active {
                0 => String::new(),
                1 => tr("1 surveillance active", "1 active watch").to_string(),
                n => tf!("{n} surveillances actives", "{n} active watches"),
            };
            let _ = item.set_text(match (watches.is_empty(), cleanup) {
                (true, false) => tr("Aucune surveillance active", "No active watch").to_string(),
                (true, true) => tr("Nettoyage planifié actif", "Scheduled cleanup on").to_string(),
                (false, false) => watches,
                (false, true) => tf!(
                    "{watches} · nettoyage planifié",
                    "{watches} · scheduled cleanup"
                ),
            });
        }
    }

    fn build_tray(&self, app: &AppHandle) -> Result<(), String> {
        if app.tray_by_id(TRAY_ID).is_some() {
            return Ok(());
        }
        if !tray_library_available() {
            return Err(tr("La bibliothèque de la zone de notification (libayatana-appindicator3) n'est pas installée.", "The notification-area library (libayatana-appindicator3) is not installed.").into());
        }
        let build = || -> tauri::Result<(MenuItem<Wry>, MenuItem<Wry>, MenuItem<Wry>)> {
            let open =
                MenuItemBuilder::with_id("tray-open", tr("Ouvrir Multitool", "Open Multitool"))
                    .build(app)?;
            let status = MenuItemBuilder::with_id("tray-status", tr("Surveillances", "Watches"))
                .enabled(false)
                .build(app)?;
            let quit =
                MenuItemBuilder::with_id("tray-quit", tr("Quitter Multitool", "Quit Multitool"))
                    .build(app)?;
            let menu = MenuBuilder::new(app)
                .item(&open)
                .item(&status)
                .separator()
                .item(&quit)
                .build()?;
            let mut tray = TrayIconBuilder::with_id(TRAY_ID)
                .tooltip("Multitool")
                .menu(&menu)
                .show_menu_on_left_click(false)
                .on_menu_event(|app, event| match event.id().as_ref() {
                    "tray-open" => show_window(app),
                    "tray-quit" => app.exit(0),
                    _ => {}
                })
                .on_tray_icon_event(|tray, event| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = event
                    {
                        show_window(tray.app_handle());
                    }
                });
            if let Some(icon) = app.default_window_icon() {
                tray = tray.icon(icon.clone());
            }
            tray.build(app)?;
            Ok((open, status, quit))
        };
        let (open, status, quit) = build().map_err(|error| {
            tf!(
                "La zone de notification n'est pas disponible : {error}",
                "The notification area is not available: {error}"
            )
        })?;
        *self.status_item.lock().unwrap_or_else(|p| p.into_inner()) = Some(status);
        *self.tray_items.lock().unwrap_or_else(|p| p.into_inner()) = Some((open, quit));
        self.refresh_tray_status();
        Ok(())
    }

    /// La langue de l'interface a changé : le menu de l'icône suit.
    pub fn language_changed(&self) {
        if let Some((open, quit)) = self.tray_items.lock().ok().and_then(|items| items.clone()) {
            let _ = open.set_text(tr("Ouvrir Multitool", "Open Multitool"));
            let _ = quit.set_text(tr("Quitter Multitool", "Quit Multitool"));
        }
        self.refresh_tray_status();
    }

    /// Faut-il cacher la fenêtre au lieu de quitter quand on la ferme ? Oui seulement si une surveillance tourne, que
    /// le réglage est actif **et** que l'icône existe (sinon l'application deviendrait introuvable).
    pub fn hide_on_close(&self, app: &AppHandle) -> bool {
        let store = lock(&self.store);
        store.background && store.busy() && app.tray_by_id(TRAY_ID).is_some()
    }

    /// Première fois que la fenêtre est cachée : une notification explique comment la retrouver et quitter.
    pub fn explain_hidden(&self, app: &AppHandle) {
        if !self.hidden_notice_sent.swap(true, Ordering::SeqCst) {
            let _ = app
                .notification()
                .builder()
                .title(tr("Multitool continue en arrière-plan", "Multitool keeps running in the background"))
                .body(tr("Les surveillances restent actives. Pour rouvrir ou quitter : icône de Multitool dans la zone de notification.", "Watches stay active. To reopen or quit: Multitool icon in the notification area."))
                .show();
        }
    }
}

/// Ce que l'interface affiche : surveillances, alertes récentes, état de l'icône.
#[tauri::command]
pub fn watch_list(app: AppHandle, monitor: tauri::State<'_, Arc<Monitor>>) -> WatchView {
    let store = lock(&monitor.store);
    WatchView {
        background: store.background,
        tray: app.tray_by_id(TRAY_ID).is_some(),
        watches: store
            .watches
            .iter()
            .map(|w| WatchRow {
                id: w.id.clone(),
                tool: w.tool.clone(),
                title: w.title.clone(),
                label: w.label.clone(),
                every_minutes: w.every_minutes,
                rule: w.rule.clone(),
                enabled: w.enabled,
                last_run: w.last_run,
                last_status: w.last_status.clone(),
                last_message: w.last_message.clone(),
            })
            .collect(),
        alerts: store.alerts.clone(),
        cleanup: store.cleanup.clone(),
        cleaning: monitor.cleaning.load(Ordering::SeqCst),
    }
}

/// Ajoute une surveillance avec les réglages saisis dans l'outil. Seuls les outils déclarés surveillables sont acceptés.
#[tauri::command]
pub fn watch_add(
    app: AppHandle,
    monitor: tauri::State<'_, Arc<Monitor>>,
    tool: String,
    input: Input,
    label: String,
    every_minutes: u32,
    rule: Rule,
) -> Result<String, String> {
    let descriptor = monitor
        .registry
        .descriptors()
        .into_iter()
        .find(|d| d.info.id == tool)
        .ok_or_else(|| tf!("Outil inconnu : {tool}", "Unknown tool: {tool}"))?;
    if !descriptor.info.watchable {
        return Err(tr(
            "Cet outil ne peut pas être surveillé.",
            "This tool cannot be watched.",
        )
        .into());
    }
    let watch = Watch {
        id: String::new(),
        tool,
        title: descriptor.info.name,
        label: label.chars().take(200).collect(),
        input,
        lang: multitool_core::lang().code().into(),
        every_minutes,
        rule,
        enabled: true,
        last_run: None,
        last_status: String::new(),
        last_message: String::new(),
        snapshot: None,
    };
    let id = lock(&monitor.store).add(watch)?;
    monitor.changed(&app);
    let _ = monitor.wake.send(());
    Ok(id)
}

#[tauri::command]
pub fn watch_remove(app: AppHandle, monitor: tauri::State<'_, Arc<Monitor>>, id: String) -> bool {
    let removed = lock(&monitor.store).remove(&id);
    monitor.changed(&app);
    removed
}

#[tauri::command]
pub fn watch_enable(
    app: AppHandle,
    monitor: tauri::State<'_, Arc<Monitor>>,
    id: String,
    enabled: bool,
) -> bool {
    let found = lock(&monitor.store).set_enabled(&id, enabled);
    monitor.changed(&app);
    let _ = monitor.wake.send(());
    found
}

/// Relance une surveillance tout de suite (le nouveau relevé sert de référence si c'est la première exécution).
#[tauri::command]
pub fn watch_run_now(monitor: tauri::State<'_, Arc<Monitor>>, id: String) -> bool {
    let mut store = lock(&monitor.store);
    let Some(watch) = store.watches.iter_mut().find(|w| w.id == id && w.enabled) else {
        return false;
    };
    watch.last_run = None;
    drop(store);
    let _ = monitor.wake.send(());
    true
}

#[tauri::command]
pub fn watch_clear_alerts(app: AppHandle, monitor: tauri::State<'_, Arc<Monitor>>) {
    lock(&monitor.store).alerts.clear();
    monitor.changed(&app);
}

/// Active ou coupe « continuer dans la zone de notification quand on ferme la fenêtre » (crée ou retire l'icône).
#[tauri::command]
pub fn watch_set_background(
    app: AppHandle,
    monitor: tauri::State<'_, Arc<Monitor>>,
    enabled: bool,
) -> Result<(), String> {
    if enabled {
        monitor.build_tray(&app)?;
    } else if let Some(tray) = app.remove_tray_by_id(TRAY_ID) {
        drop(tray);
        *monitor
            .status_item
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = None;
    }
    lock(&monitor.store).background = enabled;
    monitor.changed(&app);
    Ok(())
}

/// Règle le nettoyage planifié des fichiers temporaires (désactivé : les réglages et le dernier résultat sont gardés).
#[tauri::command]
pub fn watch_set_cleanup(
    app: AppHandle,
    monitor: tauri::State<'_, Arc<Monitor>>,
    enabled: bool,
    every_minutes: u32,
    older_than_hours: u32,
) -> Result<(), String> {
    lock(&monitor.store).set_cleanup(
        enabled,
        every_minutes,
        older_than_hours,
        now(),
        monitor.minute,
    )?;
    monitor.changed(&app);
    Ok(())
}

/// Ce que le nettoyage planifié supprimerait maintenant (aperçu : rien n'est supprimé).
#[tauri::command]
pub async fn watch_cleanup_preview(
    monitor: tauri::State<'_, Arc<Monitor>>,
    older_than_hours: u32,
) -> Result<Output, String> {
    let monitor = Arc::clone(&monitor);
    tauri::async_runtime::spawn_blocking(move || {
        monitor
            .registry
            .result_action(
                "temp_cleaner",
                "preview_scheduled",
                &[],
                &older_than_hours.clamp(1, 720).to_string(),
                &Input::new(),
                &|_| {},
            )
            .map_err(|error| error.to_string())
    })
    .await
    .map_err(|error| tf!("Tâche interrompue : {error}", "Task interrupted: {error}"))?
}

/// Lance le nettoyage tout de suite, en tâche de fond (l'interface suit l'état par `watch_list`).
#[tauri::command]
pub fn watch_cleanup_now(
    app: AppHandle,
    monitor: tauri::State<'_, Arc<Monitor>>,
    older_than_hours: u32,
) -> Result<(), String> {
    if !(1..=720).contains(&older_than_hours) {
        return Err(tr(
            "L'ancienneté des fichiers doit être de 1 à 720 heures.",
            "File age must be from 1 to 720 hours.",
        )
        .into());
    }
    if monitor.cleaning.load(Ordering::SeqCst) {
        return Err(tr(
            "Un nettoyage est déjà en cours.",
            "A cleanup is already running.",
        )
        .into());
    }
    let monitor = Arc::clone(&monitor);
    std::thread::spawn(move || monitor.run_cleanup(&app, older_than_hours));
    Ok(())
}
