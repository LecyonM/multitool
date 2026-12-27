//! « Moniteur de performances » : courbes en direct du processeur, de la mémoire, des disques (débit de lecture et
//! d'écriture) et des cartes réseau (débit reçu et émis). Lecture seule, sans droits particuliers. Application seulement :
//! comme les autres outils en direct, `run` n'a rien à rendre en ligne de commande.
//!
//! - `probe.rs` : le système (`sysinfo`) derrière l'interface `Probe` ;
//! - `alarm.rs` : seuils d'alerte et journal ;
//! - `model.rs` : l'historique (600 mesures par courbe au moins, jusqu'à 12 heures), pourcentages et débits tirés des compteurs cumulés ;
//! - `view.rs` / `detail.rs` : tableau, courbe, détail d'une ligne, export CSV ;
//! - `session.rs` : le fil de mesure et le contrat `LiveSession` ;
//! - `scripted.rs` : relevés écrits d'avance (tests, démonstration).

mod alarm;
mod detail;
mod model;
mod probe;
#[cfg(any(test, feature = "uninstaller-fixture"))]
mod scripted;
mod session;
mod view;

#[cfg(test)]
mod tests;

use std::sync::Arc;
use std::time::Duration;

use alarm::Limits;
use multitool_core::i18n::tr;
use multitool_core::{Field, Input, LiveSession, Output, Registry, Utility, UtilityError, UtilityInfo};
use serde_json::json;

pub fn register(registry: &mut Registry) {
    registry.register(Box::new(PerformanceMonitor));
}

pub struct PerformanceMonitor;

/// Intervalle le plus court : le processeur ne se mesure pas sur moins de 200 ms, et un relevé complet n'est pas gratuit.
const MIN_INTERVAL: f64 = 0.5;
const MAX_INTERVAL: f64 = 10.0;

impl Utility for PerformanceMonitor {
    fn info(&self) -> UtilityInfo {
        UtilityInfo::new(
            "performance_monitor",
            tr("Moniteur de performances", "Performance monitor"),
            tr(
                "Trace en direct l'utilisation du processeur, de la mémoire, le débit de chaque disque et de chaque carte réseau, avec un historique de 10 minutes à 12 heures et des seuils d'alerte.",
                "Plots live processor and memory use and the throughput of each disk and network adapter, with 10 minutes to 12 hours of history and alert thresholds.",
            ),
            "Système",
        )
        .order(45)
        .live(multitool_core::LiveWords::new(
tr("Démarrer le suivi", "Start monitoring"),
tr("Fermer le suivi", "Close the monitor"),
tr("Mesures en direct", "Live measurements"),
tr("Mesures suivies", "Monitored measurements"),
tr("Suivi arrêté. Les mesures restent consultables.", "Monitoring stopped. The measurements remain available."),
tr("Suivi fermé.", "Monitor closed."),
tr("Cette mesure n'est plus suivie.", "This measurement is no longer monitored."),
"performances",
))
    }

    fn fields(&self) -> Vec<Field> {
        vec![Field::number("interval", tr("Intervalle entre deux mesures (secondes)", "Interval between two measurements (seconds)")).default_value(json!(1)).range(MIN_INTERVAL, MAX_INTERVAL),
            Field::select(
                "history",
                tr("Historique gardé (au moins 600 mesures)", "History kept (at least 600 measurements)"),
                &[("10", tr("10 minutes", "10 minutes")), ("30", tr("30 minutes", "30 minutes")), ("60", tr("1 heure", "1 hour")), ("240", tr("4 heures", "4 hours")), ("720", tr("12 heures", "12 hours"))],
            )
            .default_value(json!("10")),
            Field::number("alert_cpu", tr("Alerte si le processeur dépasse (% ; vide = pas d'alerte)", "Alert if the processor exceeds (%; empty = no alert)")).range(1.0, 100.0).placeholder("90").optional().advanced(),
            Field::number("alert_memory", tr("Alerte si la mémoire dépasse (% ; vide = pas d'alerte)", "Alert if the memory exceeds (%; empty = no alert)")).range(1.0, 100.0).placeholder("90").optional().advanced(),
            Field::number("alert_disk", tr("Alerte si un disque dépasse (Mo/s, lecture ou écriture ; vide = pas d'alerte)", "Alert if a disk exceeds (MB/s, read or write; empty = no alert)")).range(0.1, 100_000.0).placeholder("200").optional().advanced(),
            Field::number("alert_network", tr("Alerte si une carte réseau dépasse (Mo/s, réception ou émission ; vide = pas d'alerte)", "Alert if a network adapter exceeds (MB/s, download or upload; empty = no alert)")).range(0.1, 100_000.0).placeholder("50").optional().advanced(),
            Field::number("alert_hold", tr("Durée du dépassement avant l'alerte (secondes)", "How long it must exceed before the alert (seconds)")).default_value(json!(alarm::DEFAULT_HOLD)).range(1.0, 3600.0).optional().advanced(),
        ]
    }

    fn run(&self, _input: &Input) -> Result<Output, UtilityError> {
        Err(UtilityError::Failed(tr("Cet outil fonctionne en direct : utilisez « Démarrer le suivi ».", "This tool works live: use “Start monitoring”.").into()))
    }

    fn start_live(&self, input: &Input) -> Result<Arc<dyn LiveSession>, UtilityError> {
        let seconds = interval_of(input);
        Ok(session::Session::start(current_probe(seconds), Duration::from_secs_f64(seconds), minutes_of(input), limits_of(input)))
    }
}

/// Intervalle choisi, ramené entre 0,5 et 10 secondes (1 s si le champ est vide ou illisible).
fn interval_of(input: &Input) -> f64 {
    input.number("interval").filter(|v| v.is_finite()).unwrap_or(1.0).clamp(MIN_INTERVAL, MAX_INTERVAL)
}

/// Durée d'historique choisie, en minutes : 10 par défaut, 12 heures au plus.
fn minutes_of(input: &Input) -> f64 {
    input.number("history").filter(|v| v.is_finite()).unwrap_or(10.0).clamp(10.0, 720.0)
}

/// Seuils choisis ; un champ vide, nul ou illisible ne donne pas d'alerte. Les débits sont saisis en Mo/s, comme ils sont affichés.
fn limits_of(input: &Input) -> Limits {
    let positive = |id: &str| input.number(id).filter(|v| v.is_finite() && *v > 0.0);
    let rate = |id: &str| positive(id).map(|v| v * 1024.0 * 1024.0);
    Limits { cpu: positive("alert_cpu"), memory: positive("alert_memory"), disk: rate("alert_disk"), net: rate("alert_network"), hold: positive("alert_hold").unwrap_or(alarm::DEFAULT_HOLD).clamp(1.0, 3600.0) }
}

/// Le vrai système, ou — pour les essais de bout en bout — une machine de démonstration.
fn current_probe(seconds: f64) -> Box<dyn probe::Probe> {
    #[cfg(feature = "uninstaller-fixture")]
    if std::env::var_os("MULTITOOL_PERF_FIXTURE").is_some() {
        return Box::new(scripted::Demo::new(seconds));
    }
    let _ = seconds;
    Box::new(probe::SysProbe::new())
}
