//! Seuils d'alerte : une grandeur qui reste au-dessus de son seuil assez longtemps déclenche une alerte, une seule fois par
//! épisode ; elle prend fin quand la grandeur est restée aussi longtemps au-dessous. Un pic isolé ne déclenche donc rien, et
//! une valeur qui oscille autour du seuil n'enchaîne pas les messages.

use multitool_core::i18n::tr;
use multitool_core::tf;

use super::model::{Part, Series};
use super::view::{seconds_text, value_text};
use crate::modules::ping_monitor::alerts::AlertLog;

/// Durée au-dessus du seuil avant d'alerter, si rien n'est précisé.
pub const DEFAULT_HOLD: f64 = 10.0;

/// Seuils choisis (`None` : pas d'alerte). Pourcentages pour le processeur et la mémoire, octets par seconde pour les débits.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Limits {
    pub cpu: Option<f64>,
    pub memory: Option<f64>,
    /// Lecture ou écriture de chaque disque.
    pub disk: Option<f64>,
    /// Réception ou émission de chaque carte réseau.
    pub net: Option<f64>,
    /// Secondes au-dessus du seuil avant l'alerte, et au-dessous avant sa fin.
    pub hold: f64,
}

impl Default for Limits {
    fn default() -> Self {
        Limits { cpu: None, memory: None, disk: None, net: None, hold: DEFAULT_HOLD }
    }
}

impl Limits {
    pub fn of(&self, part: Part) -> Option<f64> {
        match part {
            Part::Cpu => self.cpu,
            Part::Memory => self.memory,
            Part::Swap => None,
            Part::DiskRead | Part::DiskWrite => self.disk,
            Part::NetDown | Part::NetUp => self.net,
        }
    }

    /// Les seuils choisis, en clair ; vide s'il n'y en a aucun.
    pub fn lines(&self) -> Vec<(String, String)> {
        let named = [
            (tr("Seuil du processeur", "Processor threshold"), Part::Cpu),
            (tr("Seuil de la mémoire", "Memory threshold"), Part::Memory),
            (tr("Seuil des disques", "Disk threshold"), Part::DiskRead),
            (tr("Seuil du réseau", "Network threshold"), Part::NetDown),
        ];
        let hold = seconds_text(self.hold);
        named.iter().filter_map(|(name, part)| self.of(*part).map(|limit| (name.to_string(), tf!("{} pendant {hold} s", "{} for {hold} s", value_text(part.kind(), Some(limit)))))).collect()
    }
}

/// Où en est une courbe : alerte en cours ou non, et depuis quand elle est du côté opposé.
#[derive(Debug, Clone)]
struct Episode {
    part: Part,
    key: String,
    active: bool,
    /// Instant de la première mesure de l'autre côté du seuil.
    crossing: Option<f64>,
}

#[derive(Debug, Clone, Default)]
pub struct Alarm {
    pub limits: Limits,
    pub log: AlertLog,
    episodes: Vec<Episode>,
}

impl Alarm {
    pub fn new(limits: Limits) -> Self {
        Alarm { limits, ..Alarm::default() }
    }

    /// Compare la dernière mesure d'une courbe, prise à l'instant `at`, à son seuil. `label` : son nom à l'écran.
    pub fn check(&mut self, series: &Series, label: &str, at: f64, stamp: &str) {
        let Some(limit) = self.limits.of(series.part) else { return };
        let index = match self.episodes.iter().position(|e| e.part == series.part && e.key == series.key) {
            Some(index) => index,
            None => {
                self.episodes.push(Episode { part: series.part, key: series.key.clone(), active: false, crossing: None });
                self.episodes.len() - 1
            }
        };
        let episode = &mut self.episodes[index];
        // Une mesure absente (disque retiré, carte débranchée) compte comme « au-dessous » : l'alerte ne reste pas bloquée.
        let above = series.last().is_some_and(|v| v > limit);
        if above == episode.active {
            episode.crossing = None;
            return;
        }
        let since = *episode.crossing.get_or_insert(at);
        // Un relevé part parfois quelques millisecondes en avance sur le compte rond : tolérance d'un vingtième de seconde.
        if at - since + 0.05 < self.limits.hold {
            return;
        }
        (episode.active, episode.crossing) = (above, None);
        let (limit, now) = (value_text(series.kind(), Some(limit)), value_text(series.kind(), series.last()));
        let lasted = format!("{:.0}", at - since);
        let text = if above {
            tf!("⚠ {label} : au-dessus de {limit} depuis {lasted} s (maintenant {now}).", "⚠ {label}: above {limit} for {lasted} s (now {now}).")
        } else {
            tf!("✔ {label} : revenu sous {limit} (maintenant {now}).", "✔ {label}: back below {limit} (now {now}).")
        };
        self.log.push(stamp, &text);
    }

    pub fn is_active(&self, series: &Series) -> bool {
        self.episodes.iter().any(|e| e.active && e.part == series.part && e.key == series.key)
    }

    /// Nombre d'alertes en cours.
    pub fn active(&self) -> usize {
        self.episodes.iter().filter(|e| e.active).count()
    }

    /// Oublie le journal et les épisodes ; les seuils restent.
    pub fn clear(&mut self) {
        self.log.clear();
        self.episodes.clear();
    }
}
