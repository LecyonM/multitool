//! Alertes du ping continu : seuils de latence et de perte choisis par l'utilisateur, passage hors ligne et retour,
//! et journal des alertes. Une alerte ne se déclenche qu'une fois par épisode (changement d'état), jamais à chaque mesure.

use std::collections::VecDeque;

use super::{Entry, OUTAGE_AFTER};

use multitool_core::tf;

/// Nombre de mesures de suite au-dessus du seuil pour déclencher l'alerte de latence (un pic isolé ne déclenche rien).
pub const LATENCY_WINDOW: usize = 3;
/// Nombre de dernières mesures sur lesquelles on calcule la perte, et minimum pour en juger.
pub const LOSS_WINDOW: usize = 20;
pub const LOSS_MIN_SAMPLES: usize = 10;
/// Alertes gardées en mémoire.
const KEEP: usize = 200;

/// Seuils d'alerte ; `None` = pas de seuil.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Thresholds {
    pub latency_ms: Option<f64>,
    pub loss_percent: Option<f64>,
}

/// Épisodes d'alerte en cours pour une cible.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Flags {
    offline: bool,
    slow: bool,
    lossy: bool,
}

impl Flags {
    /// Nombre d'alertes actuellement en cours pour cette cible.
    pub fn active(&self) -> usize {
        [self.offline, self.slow, self.lossy].iter().filter(|f| **f).count()
    }
}

/// Compare la cible aux seuils après une mesure et renvoie les nouvelles alertes (« ⚠ » : début, « ✔ » : retour à la normale).
pub fn evaluate(entry: &mut Entry, thresholds: &Thresholds) -> Vec<String> {
    let mut out = Vec::new();
    let label = entry.label.clone();
    let offline = entry.lost_in_a_row >= OUTAGE_AFTER;
    if offline != entry.flags.offline {
        entry.flags.offline = offline;
        out.push(if offline { tf!("⚠ {label} est hors ligne ({OUTAGE_AFTER} mesures perdues de suite).", "⚠ {label} is offline ({OUTAGE_AFTER} measurements lost in a row).") } else { tf!("✔ {label} répond de nouveau.", "✔ {label} answers again.") });
    }
    if offline {
        return out; // pas la peine d'ajouter « latence » ou « perte » à une cible qui ne répond plus
    }
    if let Some(limit) = thresholds.latency_ms {
        // Alerte quand les trois dernières mesures dépassent toutes le seuil, retour quand elles sont toutes dessous ;
        // un mélange (ou une mesure perdue) ne change rien, ce qui évite les va-et-vient autour du seuil.
        let recent: Vec<Option<f64>> = entry.trace.iter().rev().take(LATENCY_WINDOW).copied().collect();
        if recent.len() == LATENCY_WINDOW && recent.iter().all(Option::is_some) {
            let last = recent[0].unwrap_or(0.0);
            let verdict = if recent.iter().flatten().all(|v| *v > limit) {
                Some(true)
            } else if recent.iter().flatten().all(|v| *v <= limit) {
                Some(false)
            } else {
                None
            };
            if let Some(slow) = verdict.filter(|slow| *slow != entry.flags.slow) {
                entry.flags.slow = slow;
                out.push(if slow { tf!("⚠ {label} : latence au-dessus de {limit:.0} ms depuis {LATENCY_WINDOW} mesures (dernière : {last:.0} ms).", "⚠ {label}: latency above {limit:.0} ms for {LATENCY_WINDOW} measurements (last: {last:.0} ms).") } else { tf!("✔ {label} : latence revenue sous {limit:.0} ms.", "✔ {label}: latency back below {limit:.0} ms.") });
            }
        }
    }
    if let Some(limit) = thresholds.loss_percent {
        let recent: Vec<Option<f64>> = entry.trace.iter().rev().take(LOSS_WINDOW).copied().collect();
        if recent.len() >= LOSS_MIN_SAMPLES {
            let loss = recent.iter().filter(|s| s.is_none()).count() as f64 * 100.0 / recent.len() as f64;
            let lossy = loss > limit;
            if lossy != entry.flags.lossy {
                entry.flags.lossy = lossy;
                out.push(if lossy { tf!("⚠ {label} : {loss:.0} % de perte sur les {} dernières mesures (seuil {limit:.0} %).", "⚠ {label}: {loss:.0} % loss over the last {} measurements (threshold {limit:.0} %).", recent.len()) } else { tf!("✔ {label} : perte revenue sous {limit:.0} %.", "✔ {label}: loss back below {limit:.0} %.") });
            }
        }
    }
    out
}

/// Journal des alertes déclenchées depuis le début de la surveillance, numérotées pour que l'interface ne reçoive que les nouvelles.
#[derive(Debug, Clone, Default)]
pub struct AlertLog {
    items: VecDeque<(u64, String, String)>,
    last: u64,
}

impl AlertLog {
    /// Ajoute une alerte survenue à l'heure `time` (texte déjà mis en forme).
    pub fn push(&mut self, time: &str, text: &str) {
        self.last += 1;
        self.items.push_back((self.last, time.to_string(), text.to_string()));
        if self.items.len() > KEEP {
            self.items.pop_front();
        }
    }

    /// Alertes numérotées après `cursor`, et le nouveau curseur.
    pub fn since(&self, cursor: u64) -> (Vec<String>, u64) {
        (self.items.iter().filter(|(n, _, _)| *n > cursor).map(|(_, _, text)| text.clone()).collect(), self.last)
    }

    /// Toutes les alertes, une ligne chacune : heure puis texte.
    pub fn lines(&self) -> Vec<String> {
        self.items.iter().map(|(_, time, text)| format!("{time}  {text}")).collect()
    }

    /// Nombre d'alertes gardées.
    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.items.len()
    }

    /// Oublie tout, numérotation comprise (l'interface repart aussi de zéro quand on vide).
    pub fn clear(&mut self) {
        self.items.clear();
        self.last = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn feed(entry: &mut Entry, thresholds: &Thresholds, samples: &[Option<f64>]) -> Vec<String> {
        let mut out = Vec::new();
        for s in samples {
            entry.record(*s);
            out.extend(evaluate(entry, thresholds));
        }
        out
    }

    fn ms(values: &[f64]) -> Vec<Option<f64>> {
        values.iter().map(|v| Some(*v)).collect()
    }

    #[test]
    fn going_offline_and_coming_back_alert_once_each() {
        let mut e = Entry::new("1.1.1.1", "1.1.1.1");
        let none = Thresholds::default();
        assert!(feed(&mut e, &none, &[Some(10.0), Some(11.0), None, None]).is_empty(), "deux pertes : pas encore une panne");
        let down = feed(&mut e, &none, &[None, None, None]);
        assert_eq!(down, vec!["⚠ 1.1.1.1 est hors ligne (3 mesures perdues de suite)."], "une seule alerte pour toute la panne");
        assert_eq!(e.flags.active(), 1);
        assert_eq!(feed(&mut e, &none, &[Some(12.0)]), vec!["✔ 1.1.1.1 répond de nouveau."]);
        assert_eq!(e.flags.active(), 0);
        assert!(feed(&mut e, &none, &[Some(12.0), Some(13.0)]).is_empty());
    }

    #[test]
    fn latency_alert_needs_three_slow_measures_in_a_row_and_clears_when_all_are_back_under() {
        let mut e = Entry::new("x", "x");
        let t = Thresholds { latency_ms: Some(100.0), loss_percent: None };
        assert!(feed(&mut e, &t, &ms(&[20.0, 30.0, 500.0, 25.0, 400.0, 450.0])).is_empty(), "un pic isolé, puis deux mesures lentes seulement");
        let slow = feed(&mut e, &t, &ms(&[430.0]));
        assert_eq!(slow, vec!["⚠ x : latence au-dessus de 100 ms depuis 3 mesures (dernière : 430 ms)."]);
        assert!(feed(&mut e, &t, &ms(&[600.0, 90.0, 500.0, 95.0])).is_empty(), "un mélange ne fait ni alerte ni retour : pas de va-et-vient");
        let back = feed(&mut e, &t, &ms(&[80.0, 70.0]));
        assert_eq!(back, vec!["✔ x : latence revenue sous 100 ms."]);
        assert_eq!(e.flags.active(), 0);
    }

    #[test]
    fn a_lost_measure_leaves_the_latency_state_unchanged() {
        let mut e = Entry::new("x", "x");
        let t = Thresholds { latency_ms: Some(50.0), loss_percent: None };
        assert_eq!(feed(&mut e, &t, &ms(&[60.0, 70.0, 80.0])).len(), 1);
        assert!(feed(&mut e, &t, &[None, Some(10.0), Some(10.0)]).is_empty(), "la fenêtre contient une perte : rien à conclure");
        assert_eq!(feed(&mut e, &t, &ms(&[10.0])).len(), 1, "trois réponses rapides d'affilée : retour à la normale");
    }

    #[test]
    fn loss_alert_waits_for_enough_measures_then_follows_the_last_twenty() {
        let mut e = Entry::new("x", "x");
        let t = Thresholds { latency_ms: None, loss_percent: Some(10.0) };
        // 9 mesures dont 2 perdues non consécutives : trop peu de mesures pour juger.
        assert!(feed(&mut e, &t, &[Some(5.0), None, Some(5.0), Some(5.0), None, Some(5.0), Some(5.0), Some(5.0), Some(5.0)]).is_empty());
        let alert = feed(&mut e, &t, &[Some(5.0)]);
        assert_eq!(alert, vec!["⚠ x : 20 % de perte sur les 10 dernières mesures (seuil 10 %)."]);
        assert!(feed(&mut e, &t, &ms(&[5.0; 9])).is_empty(), "2 pertes sur 19 : 10,5 %, toujours au-dessus du seuil");
        assert_eq!(feed(&mut e, &t, &ms(&[5.0])), vec!["✔ x : perte revenue sous 10 %."], "2 pertes sur 20 : 10 %, plus au-dessus");
    }

    #[test]
    fn an_offline_target_only_reports_the_outage() {
        let mut e = Entry::new("x", "x");
        let t = Thresholds { latency_ms: Some(10.0), loss_percent: Some(30.0) };
        feed(&mut e, &t, &ms(&[1.0; 12]));
        let alerts = feed(&mut e, &t, &[None, None, None, None, None]);
        assert_eq!(alerts, vec!["⚠ x est hors ligne (3 mesures perdues de suite)."], "{alerts:?}");
    }

    #[test]
    fn clearing_an_entry_forgets_its_alert_state() {
        let mut e = Entry::new("x", "x");
        feed(&mut e, &Thresholds::default(), &[None, None, None]);
        assert_eq!(e.flags.active(), 1);
        let fresh = Entry::new("x", "x");
        assert_eq!(fresh.flags.active(), 0);
    }

    #[test]
    fn the_log_numbers_alerts_and_returns_only_the_new_ones() {
        let mut log = AlertLog::default();
        assert_eq!(log.since(0), (vec![], 0));
        log.push("10:00:00", "⚠ a");
        log.push("10:00:05", "✔ a");
        assert_eq!(log.since(0), (vec!["⚠ a".to_string(), "✔ a".to_string()], 2));
        assert_eq!(log.since(1), (vec!["✔ a".to_string()], 2));
        assert_eq!(log.since(2), (vec![], 2));
        assert_eq!(log.lines(), vec!["10:00:00  ⚠ a", "10:00:05  ✔ a"]);
        for i in 0..(KEEP + 20) {
            log.push("t", &format!("n{i}"));
        }
        assert_eq!(log.len(), KEEP);
        assert_eq!(log.since(0).0.last().map(String::as_str), Some(format!("n{}", KEEP + 19).as_str()));
        log.clear();
        assert_eq!((log.len(), log.since(0).1), (0, 0));
    }
}
