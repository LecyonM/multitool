//! La session en direct : un fil prend un relevé à intervalle régulier et le donne au modèle ; l'interface vient lire.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use multitool_core::i18n::tr;
use multitool_core::tf;
use multitool_core::{Grid, LiveDetail, LiveExport, LiveFeatures, LivePoll, LiveSession, Output};

use super::alarm::Limits;
use super::detail;
use super::model::Model;
use super::probe::Probe;
use super::view;

struct Shared {
    model: Mutex<Model>,
    running: AtomicBool,
}

pub struct Session {
    shared: Arc<Shared>,
    worker: Mutex<Option<JoinHandle<()>>>,
}

/// Verrou d'un `Mutex` même si un autre fil a paniqué en le tenant (les mesures restent lisibles).
fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Heure locale `HH:MM:SS`.
fn local_time() -> String {
    jiff::Timestamp::now().to_zoned(jiff::tz::TimeZone::system()).strftime("%H:%M:%S").to_string()
}

impl Session {
    /// Démarre les mesures : un relevé de départ tout de suite, puis un toutes les `interval`.
    pub fn start(mut probe: Box<dyn Probe>, interval: Duration, minutes: f64, limits: Limits) -> Arc<Session> {
        let model = Model::new(interval.as_secs_f64()).with(minutes, limits);
        let shared = Arc::new(Shared { model: Mutex::new(model), running: AtomicBool::new(true) });
        let worker = Arc::clone(&shared);
        let handle = thread::spawn(move || {
            let started = Instant::now();
            lock(&worker.model).feed(probe.read(), 0.0, &local_time());
            let mut next = started + interval;
            while worker.running.load(Ordering::Relaxed) {
                if Instant::now() < next {
                    thread::sleep(Duration::from_millis(25));
                    continue;
                }
                let reading = probe.read();
                let at = started.elapsed().as_secs_f64();
                lock(&worker.model).feed(reading, at, &local_time());
                next = after(next, interval, Instant::now());
            }
        });
        Arc::new(Session { shared, worker: Mutex::new(Some(handle)) })
    }

    fn model(&self) -> MutexGuard<'_, Model> {
        lock(&self.shared.model)
    }

    /// Mesures prises jusqu'ici.
    #[cfg(test)]
    pub fn samples(&self) -> u64 {
        self.model().samples
    }

    fn running(&self) -> bool {
        self.shared.running.load(Ordering::Relaxed)
    }
}

/// Instant du relevé suivant : à cadence fixe, mais jamais dans le passé. Une machine qui a pris du retard (veille, forte
/// charge, relevé trop long) ne rattrape pas ses relevés en rafale, et n'en fait pas non plus un second aussitôt (deux
/// relevés presque au même instant donneraient un faux pic de débit) : le suivant est à un intervalle d'ici.
pub(super) fn after(next: Instant, interval: Duration, now: Instant) -> Instant {
    let planned = next + interval;
    if planned > now {
        planned
    } else {
        now + interval
    }
}

impl LiveSession for Session {
    fn features(&self) -> LiveFeatures {
        LiveFeatures {
            exports: vec![LiveExport::new("csv", tr("Exporter .csv", "Export .csv"), "csv")],
            follow: false,
            empty: tr("Première mesure en cours…", "First measurement in progress…").into(),
            select_first: true,
            // Le tableau dit déjà tout ; la synthèse n'apporte quelque chose qu'avec des alertes à relire.
            summary: !self.model().alarm.limits.lines().is_empty(),
            ..LiveFeatures::default()
        }
    }

    fn columns(&self) -> Vec<String> {
        view::columns()
    }

    fn poll(&self, cursor: u64, _filter: &str) -> Result<LivePoll, String> {
        let model = self.model();
        let rows = view::rows(&model);
        let total = rows.len() as u64;
        // Le curseur numérote les alertes : chacune n'est remise qu'une fois (le tableau, lui, est remplacé en entier).
        let (alerts, cursor) = model.alarm.log.since(cursor);
        Ok(LivePoll { rows, cursor, running: self.running(), status: view::status(&model, self.running()), total, snapshot: true, alerts })
    }

    fn detail(&self, id: u64) -> Option<LiveDetail> {
        detail::detail(&self.model(), id)
    }

    fn summary(&self, _filter: &str) -> Output {
        let model = self.model();
        let mut grid = Grid::new(&[tr("Mesure", "Measure"), tr("Maintenant", "Now"), tr("Moyenne", "Average"), tr("Pic", "Peak")]);
        for row in view::rows(&model) {
            grid.push(row[1..5].to_vec());
        }
        let mut lines = detail::summary_rows(&model);
        let limits = model.alarm.limits.lines();
        if limits.is_empty() {
            return Output::table(lines).with_grid(grid);
        }
        let log = model.alarm.log.lines();
        lines.extend(limits);
        lines.push((tr("Alertes et retours à la normale", "Alerts and returns to normal").into(), log.len().to_string()));
        let text = if log.is_empty() { tr("Aucune alerte depuis le début du suivi.", "No alert since monitoring began.").to_string() } else { tf!("Alertes (heure locale, la plus ancienne en premier) :\n{}", "Alerts (local time, oldest first):\n{}", log.join("\n")) };
        Output::table(lines).with_grid(grid).with_text(text)
    }

    fn export(&self, format: &str, _filter: &str, path: &str) -> Result<String, String> {
        match format {
            "csv" => std::fs::write(path, detail::csv(&self.model())).map_err(|e| tf!("Écriture impossible : {e}", "Cannot write: {e}"))?,
            other => return Err(tf!("Format inconnu : {other}", "Unknown format: {other}")),
        }
        Ok(path.to_string())
    }

    fn clear(&self) {
        self.model().clear();
    }

    fn stop(&self) {
        self.shared.running.store(false, Ordering::Relaxed);
        if let Some(handle) = lock(&self.worker).take() {
            let _ = handle.join();
        }
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.shared.running.store(false, Ordering::Relaxed);
    }
}
