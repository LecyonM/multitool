//! Application Multitool : le pont entre l'interface web (`ui/`) et le moteur Rust.
//!
//! Chaque fonction `#[tauri::command]` ci-dessous est appelée depuis le JavaScript (`invoke`). Elles ne contiennent
//! aucune logique d'outil : elles délèguent au registre (`multitool_core::Registry`), gèrent les sessions « live »
//! (ping continu, capture…), l'export CSV/JSON/PDF, l'élévation de droits (`elevate`) et la mise à jour (`update`).

// Empêche l'ouverture d'une console supplémentaire sous Windows en version finale.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod elevate;
mod monitor;
mod portable;
mod update;

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use multitool_core::i18n::tr;
use multitool_core::tf;
use multitool_core::{
    ActionOutcome, Input, LiveDetail, LivePoll, LiveSession, Output, ProgressUpdate, Registry,
    UtilityDescriptor,
};
use serde::Serialize;
use tauri::ipc::Channel;
use tauri::{Manager, State};

struct AppState {
    registry: Arc<Registry>,
    /// Sessions « en direct » ouvertes (capture de paquets…), par identifiant.
    live: Mutex<HashMap<String, Arc<dyn LiveSession>>>,
    next_live: AtomicU64,
    /// Relevés de l'état de la machine (tableau de bord) : garde le relevé précédent pour les débits.
    status: Mutex<multitool_utilities::StatusMonitor>,
}

impl AppState {
    /// Retrouve une session de capture en direct par son identifiant ; erreur si elle n'existe plus.
    fn session(&self, id: &str) -> Result<Arc<dyn LiveSession>, String> {
        self.live
            .lock()
            .map_err(|_| tr("État interne verrouillé", "Internal state locked").to_string())?
            .get(id)
            .cloned()
            .ok_or_else(|| {
                tr(
                    "Session terminée ou inconnue : relancez la capture.",
                    "Session ended or unknown: restart the capture.",
                )
                .to_string()
            })
    }
}

#[derive(Serialize)]
struct LiveStarted {
    session: String,
    columns: Vec<String>,
    features: multitool_core::LiveFeatures,
}

/// Ouvre une session en direct (ex. démarrer une capture). Les sessions précédentes du même
/// utilitaire doivent avoir été fermées par l'interface avec `live_close`.
#[tauri::command]
async fn live_start(
    state: State<'_, AppState>,
    id: String,
    input: Input,
) -> Result<LiveStarted, String> {
    let registry = Arc::clone(&state.registry);
    let session = tauri::async_runtime::spawn_blocking(move || registry.start_live(&id, &input))
        .await
        .map_err(|err| tf!("Tâche interrompue : {err}", "Task interrupted: {err}"))?
        .map_err(|err| err.to_string())?;
    let key = format!("live-{}", state.next_live.fetch_add(1, Ordering::Relaxed));
    let columns = session.columns();
    let features = session.features();
    state
        .live
        .lock()
        .map_err(|_| tr("État interne verrouillé", "Internal state locked").to_string())?
        .insert(key.clone(), session);
    Ok(LiveStarted {
        session: key,
        columns,
        features,
    })
}

/// Commande de l'interface : renvoie les éléments arrivés depuis `cursor` (filtrés), pour mettre à jour le tableau en direct.
#[tauri::command]
async fn live_poll(
    state: State<'_, AppState>,
    session: String,
    cursor: u64,
    filter: String,
) -> Result<LivePoll, String> {
    state.session(&session)?.poll(cursor, &filter)
}

/// Commande de l'interface : détail complet d'un élément (couches, explication, contenu brut).
#[tauri::command]
async fn live_detail(
    state: State<'_, AppState>,
    session: String,
    id: u64,
) -> Result<Option<LiveDetail>, String> {
    Ok(state.session(&session)?.detail(id))
}

/// Commande de l'interface : synthèse des éléments retenus par le filtre (calculée hors du fil principal).
#[tauri::command]
async fn live_summary(
    state: State<'_, AppState>,
    session: String,
    filter: String,
) -> Result<Output, String> {
    let session = state.session(&session)?;
    tauri::async_runtime::spawn_blocking(move || session.summary(&filter))
        .await
        .map_err(|err| tf!("Tâche interrompue : {err}", "Task interrupted: {err}"))
}

/// Commande de l'interface : exporte les éléments retenus vers un fichier au format choisi et renvoie le message de confirmation.
#[tauri::command]
async fn live_export(
    state: State<'_, AppState>,
    session: String,
    format: String,
    filter: String,
    path: String,
) -> Result<String, String> {
    let session = state.session(&session)?;
    tauri::async_runtime::spawn_blocking(move || session.export(&format, &filter, &path))
        .await
        .map_err(|err| tf!("Tâche interrompue : {err}", "Task interrupted: {err}"))?
}

/// Commande de l'interface : vide les éléments déjà reçus sans arrêter la session.
#[tauri::command]
async fn live_clear(state: State<'_, AppState>, session: String) -> Result<(), String> {
    state.session(&session)?.clear();
    Ok(())
}

/// Commande de l'interface : arrête la session en direct.
#[tauri::command]
async fn live_stop(state: State<'_, AppState>, session: String) -> Result<(), String> {
    state.session(&session)?.stop();
    Ok(())
}

/// Arrête et oublie la session (l'interface la quitte).
#[tauri::command]
async fn live_close(state: State<'_, AppState>, session: String) -> Result<(), String> {
    let removed = state
        .live
        .lock()
        .map_err(|_| tr("État interne verrouillé", "Internal state locked").to_string())?
        .remove(&session);
    if let Some(found) = removed {
        found.stop();
    }
    Ok(())
}

/// Cherche une version plus récente sur GitHub (appelé une fois au lancement).
#[tauri::command]
async fn check_update() -> Result<Option<update::UpdateInfo>, String> {
    tauri::async_runtime::spawn_blocking(|| update::check(env!("CARGO_PKG_VERSION")))
        .await
        .map_err(|err| tf!("Tâche interrompue : {err}", "Task interrupted: {err}"))?
}

/// « Mettre à jour maintenant » : télécharge l'installateur, vérifie son empreinte, lance l'installation puis ferme
/// l'application (après une courte pause pour que l'interface affiche le message).
#[tauri::command]
async fn install_update(
    app: tauri::AppHandle,
    download: String,
    sha256: Option<String>,
    size: Option<u64>,
    on_progress: Channel<ProgressUpdate>,
) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || {
        update::install(&download, sha256.as_deref(), size, &|fraction, message| {
            let _ = on_progress.send(ProgressUpdate::new(fraction, message));
        })
    })
    .await
    .map_err(|err| tf!("Tâche interrompue : {err}", "Task interrupted: {err}"))??;
    std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(2500));
        app.exit(0);
    });
    Ok(())
}

/// Ouvre la page de téléchargement dans le navigateur.
#[tauri::command]
async fn open_update_page(url: String) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || update::open_page(&url))
        .await
        .map_err(|err| tf!("Tâche interrompue : {err}", "Task interrupted: {err}"))?
}

/// Version installée, affichée dans l'interface.
#[tauri::command]
fn app_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

/// Où l'application garde ses données : le dossier à côté du programme en mode portable, `None` sinon.
#[tauri::command]
fn portable_data_dir() -> Option<String> {
    portable::data_dir().map(|dir| dir.display().to_string())
}

/// Langue de l'interface (`fr` ou `en`) : à appeler avant de demander la liste des outils. Renvoie la langue retenue ;
/// un code inconnu laisse le français. Les textes du moteur (noms, résultats, erreurs, notifications) suivent.
#[tauri::command]
fn set_language(app: tauri::AppHandle, code: String) -> String {
    let lang = multitool_core::Lang::from_code(&code).unwrap_or_default();
    multitool_core::set_lang(lang);
    if let Some(monitor) = app.try_state::<Arc<monitor::Monitor>>() {
        monitor.language_changed();
    }
    lang.code().to_string()
}

/// Liste des utilitaires (infos + champs) : l'interface s'en sert pour se construire.
#[tauri::command]
fn list_utilities(state: State<'_, AppState>) -> Vec<UtilityDescriptor> {
    state.registry.descriptors()
}

/// Exécute un utilitaire hors du thread principal pour ne jamais figer la fenêtre.
/// L'avancement est envoyé à l'interface au fil de l'eau par `on_progress`.
#[tauri::command]
async fn run_utility(
    state: State<'_, AppState>,
    id: String,
    input: Input,
    on_progress: Channel<ProgressUpdate>,
) -> Result<Output, String> {
    let registry = Arc::clone(&state.registry);
    tauri::async_runtime::spawn_blocking(move || {
        registry.run_with_progress(&id, &input, &|update| {
            // Si la fenêtre ne reçoit plus rien (fermée), on continue quand même.
            let _ = on_progress.send(update);
        })
    })
    .await
    .map_err(|err| tf!("Tâche interrompue : {err}", "Task interrupted: {err}"))?
    .map_err(|err| err.to_string())
}

/// Clic sur un bouton d'un tableau sélectionnable (ex. « Supprimer la sélection »).
#[tauri::command]
async fn result_action(
    state: State<'_, AppState>,
    id: String,
    action: String,
    keys: Vec<String>,
    context: String,
    input: Input,
    on_progress: Channel<ProgressUpdate>,
) -> Result<Output, String> {
    let registry = Arc::clone(&state.registry);
    tauri::async_runtime::spawn_blocking(move || {
        registry.result_action(&id, &action, &keys, &context, &input, &|update| {
            let _ = on_progress.send(update);
        })
    })
    .await
    .map_err(|err| tf!("Tâche interrompue : {err}", "Task interrupted: {err}"))?
    .map_err(|err| err.to_string())
}

/// Avant l'exécution : raison pour laquelle l'utilitaire voudrait les droits administrateur (`None` : rien à demander).
#[tauri::command]
async fn elevation_needed(
    state: State<'_, AppState>,
    id: String,
    input: Input,
) -> Result<Option<String>, String> {
    let registry = Arc::clone(&state.registry);
    tauri::async_runtime::spawn_blocking(move || registry.elevation_needed(&id, &input))
        .await
        .map_err(|err| tf!("Tâche interrompue : {err}", "Task interrupted: {err}"))
}

/// Relance Multitool en administrateur (demande UAC) puis ferme cette instance si la demande est acceptée.
#[tauri::command]
async fn relaunch_as_admin(app: tauri::AppHandle) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(elevate::relaunch_as_admin)
        .await
        .map_err(|err| tf!("Tâche interrompue : {err}", "Task interrupted: {err}"))??;
    std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(800));
        app.exit(0);
    });
    Ok(())
}

/// Clic sur le bouton d'un champ (ex. « Ajouter mes réseaux ») : renvoie la nouvelle valeur du champ.
#[tauri::command]
async fn field_action(
    state: State<'_, AppState>,
    id: String,
    action: String,
    input: Input,
) -> Result<ActionOutcome, String> {
    let registry = Arc::clone(&state.registry);
    tauri::async_runtime::spawn_blocking(move || registry.field_action(&id, &action, &input))
        .await
        .map_err(|err| tf!("Tâche interrompue : {err}", "Task interrupted: {err}"))?
        .map_err(|err| err.to_string())
}

/// Nombre de caractères du résultat que le PDF direct ne saurait pas dessiner.
#[tauri::command]
fn pdf_coverage(title: String, output: Output) -> usize {
    multitool_export::count_unsupported(&title, &output)
}

/// Écrit le résultat en CSV, en JSON, en SVG (image d'un QR code) ou le fichier propre à l'outil (`download`, par exemple un XML Nmap),
/// à l'endroit choisi par l'utilisateur. Renvoie le chemin écrit.
#[tauri::command]
async fn export_data(
    format: String,
    title: String,
    generated_at: String,
    output: Output,
    path: String,
) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let (extension, content) = match format.as_str() {
            "csv" => ("csv", multitool_export::render_csv(&output)),
            "json" => (
                "json",
                multitool_export::render_json(
                    &title,
                    &generated_at,
                    env!("CARGO_PKG_VERSION"),
                    &output,
                )?,
            ),
            "svg" => ("svg", multitool_export::render_svg(&output)?),
            "download" => {
                let file = output.download.as_ref().ok_or(tr(
                    "Ce résultat ne propose pas de fichier à enregistrer.",
                    "This result has no file to save.",
                ))?;
                (file.extension.as_str(), file.content.clone())
            }
            other => {
                return Err(tf!(
                    "Format d'export inconnu : {other}",
                    "Unknown export format: {other}"
                ))
            }
        };
        let mut target = std::path::PathBuf::from(path);
        if !target
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case(extension))
        {
            target.as_mut_os_string().push(format!(".{extension}"));
        }
        std::fs::write(&target, content).map_err(|err| {
            tf!(
                "Impossible d'écrire le fichier « {} » : {err}",
                "Unable to write the file “{}”: {err}",
                target.display()
            )
        })?;
        Ok(target.to_string_lossy().into_owned())
    })
    .await
    .map_err(|err| tf!("Tâche interrompue : {err}", "Task interrupted: {err}"))?
}

/// Écrit le résultat dans un fichier PDF, à l'endroit choisi par l'utilisateur.
/// Renvoie le chemin réellement écrit (l'extension `.pdf` est ajoutée si elle manque).
#[tauri::command]
async fn export_pdf(
    title: String,
    generated_at: String,
    output: Output,
    path: String,
) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let mut target = std::path::PathBuf::from(path);
        if !target
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("pdf"))
        {
            target.as_mut_os_string().push(".pdf");
        }
        let (bytes, _) = multitool_export::render_pdf(&title, &generated_at, &output)?;
        std::fs::write(&target, bytes).map_err(|err| {
            tf!(
                "Impossible d'écrire le fichier « {} » : {err}",
                "Unable to write the file “{}”: {err}",
                target.display()
            )
        })?;
        Ok(target.to_string_lossy().into_owned())
    })
    .await
    .map_err(|err| tf!("Tâche interrompue : {err}", "Task interrupted: {err}"))?
}

/// État de la machine en direct pour le tableau de bord (processeur, mémoire, disques, réseau).
#[tauri::command]
async fn machine_status(
    state: State<'_, AppState>,
) -> Result<multitool_utilities::MachineStatus, String> {
    state
        .status
        .lock()
        .map(|mut monitor| monitor.sample())
        .map_err(|_| tr("État interne verrouillé", "Internal state locked").to_string())
}

/// Point d'entrée : enregistre les modules, l'état partagé et les commandes, puis lance la fenêtre.
fn main() {
    portable::activate();
    if std::env::args().any(|arg| arg == elevate::RELAUNCH_FLAG) {
        // Relance en administrateur : l'ancienne instance se ferme dans la seconde qui suit.
        std::thread::sleep(std::time::Duration::from_millis(2000));
    }
    let registry = Arc::new(multitool_utilities::registry());
    let monitor_registry = Arc::clone(&registry);
    let mut builder = tauri::Builder::default();
    // Une seule instance : relancer le programme (menu Démarrer, raccourci) quand il tourne déjà dans la zone de
    // notification rouvre la fenêtre au lieu de lancer une seconde copie qui referait les mêmes surveillances.
    // Pas en mode portable : une copie sur clé USB doit pouvoir tourner à côté d'une version installée.
    if !portable::is_active() {
        builder = builder.plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            monitor::show_window(app)
        }));
    }
    builder
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_notification::init())
        .manage(AppState {
            registry,
            live: Mutex::new(HashMap::new()),
            next_live: AtomicU64::new(1),
            status: Mutex::new(multitool_utilities::StatusMonitor::new()),
        })
        .invoke_handler(tauri::generate_handler![
            set_language,
            list_utilities,
            machine_status,
            check_update,
            install_update,
            open_update_page,
            app_version,
            portable_data_dir,
            run_utility,
            field_action,
            result_action,
            elevation_needed,
            relaunch_as_admin,
            pdf_coverage,
            export_pdf,
            export_data,
            live_start,
            live_poll,
            live_detail,
            live_summary,
            live_export,
            live_clear,
            live_stop,
            live_close,
            monitor::watch_list,
            monitor::watch_add,
            monitor::watch_remove,
            monitor::watch_enable,
            monitor::watch_run_now,
            monitor::watch_clear_alerts,
            monitor::watch_set_background,
            monitor::watch_set_cleanup,
            monitor::watch_cleanup_preview,
            monitor::watch_cleanup_now
        ])
        .on_window_event(|window, event| {
            // Avec une surveillance active et l'icône de la zone de notification, fermer la fenêtre la cache seulement.
            if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                if window.label() != "main" {
                    return;
                }
                let app = window.app_handle();
                if let Some(monitor) = app.try_state::<Arc<monitor::Monitor>>() {
                    if monitor.hide_on_close(app) {
                        api.prevent_close();
                        let _ = window.hide();
                        monitor.explain_hidden(app);
                    }
                }
            }
        })
        .setup(|app| {
            // La fenêtre est créée ici (et non par la configuration) pour pouvoir lui donner, en mode portable,
            // un dossier de données à côté du programme.
            let config = app
                .config()
                .app
                .windows
                .first()
                .cloned()
                .ok_or("la fenêtre principale manque dans tauri.conf.json")?;
            let mut window = tauri::WebviewWindowBuilder::from_config(app.handle(), &config)?;
            if let Some(dir) = portable::webview_dir() {
                window = window.data_directory(dir);
            }
            window.build()?;
            let monitor = monitor::Monitor::start(app.handle(), monitor_registry);
            app.manage(monitor);
            Ok(())
        })
        .run(tauri::generate_context!())
        .expect("erreur au lancement de Multitool");
}
