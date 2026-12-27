//! « Moniteur de performances » : courbes en direct du processeur, de la mémoire, des disques (débit de lecture et
//! d'écriture) et des cartes réseau (débit reçu et émis). Lecture seule, sans droits particuliers. Application seulement :
//! comme les autres outils en direct, `run` n'a rien à rendre en ligne de commande.
//!
//! - `probe.rs` : le système (`sysinfo`) derrière l'interface `Probe` ;
//! - `model.rs` : l'historique (600 mesures par courbe), pourcentages et débits tirés des compteurs cumulés ;
//! - `view.rs` / `detail.rs` : tableau, courbe, détail d'une ligne, export CSV ;
//! - `session.rs` : le fil de mesure et le contrat `LiveSession` ;
//! - `scripted.rs` : relevés écrits d'avance (tests, démonstration).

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
                "Trace en direct l'utilisation du processeur, de la mémoire, le débit de chaque disque et de chaque carte réseau, avec 10 minutes d'historique.",
                "Plots live processor and memory use and the throughput of each disk and network adapter, with 10 minutes of history.",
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
        vec![Field::number("interval", tr("Intervalle entre deux mesures (secondes)", "Interval between two measurements (seconds)")).default_value(json!(1)).range(MIN_INTERVAL, MAX_INTERVAL)]
    }

    fn run(&self, _input: &Input) -> Result<Output, UtilityError> {
        Err(UtilityError::Failed(tr("Cet outil fonctionne en direct : utilisez « Démarrer le suivi ».", "This tool works live: use “Start monitoring”.").into()))
    }

    fn start_live(&self, input: &Input) -> Result<Arc<dyn LiveSession>, UtilityError> {
        let seconds = interval_of(input);
        Ok(session::Session::start(current_probe(seconds), Duration::from_secs_f64(seconds)))
    }
}

/// Intervalle choisi, ramené entre 0,5 et 10 secondes (1 s si le champ est vide ou illisible).
fn interval_of(input: &Input) -> f64 {
    input.number("interval").filter(|v| v.is_finite()).unwrap_or(1.0).clamp(MIN_INTERVAL, MAX_INTERVAL)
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
