//! L'historique des mesures : une courbe par grandeur (processeur, mémoire, échange, et par disque / par carte réseau).
//!
//! Le modèle ne connaît ni le temps réel ni le système : on lui donne des relevés (`Reading`) avec l'instant en secondes,
//! il en tire des pourcentages et — pour les compteurs cumulés des disques et des cartes — des débits. C'est ce qui
//! permet de le tester avec des relevés écrits d'avance.

use std::collections::{HashMap, HashSet, VecDeque};

use super::alarm::{Alarm, Limits};
use super::probe::Reading;
use super::view;

/// Mesures gardées au moins par courbe (10 minutes à une mesure par seconde).
pub const HISTORY: usize = 600;

/// Mesures à garder pour couvrir `minutes` à raison d'une toutes les `interval` secondes, jamais moins de [`HISTORY`].
pub fn capacity(minutes: f64, interval: f64) -> usize {
    ((minutes * 60.0 / interval.max(0.1)).ceil() as usize).max(HISTORY)
}

/// Une courbe est soit un pourcentage (0 à 100), soit un débit en octets par seconde.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Percent,
    Rate,
}

/// Ce que mesure une courbe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Part {
    Cpu,
    Memory,
    Swap,
    DiskRead,
    DiskWrite,
    NetDown,
    NetUp,
}

impl Part {
    pub fn kind(self) -> Kind {
        match self {
            Part::Cpu | Part::Memory | Part::Swap => Kind::Percent,
            _ => Kind::Rate,
        }
    }
}

/// Une courbe et ses statistiques depuis le début de la session.
#[derive(Debug, Clone)]
pub struct Series {
    pub part: Part,
    /// Identifiant du disque ou de la carte ; vide pour le processeur et la mémoire.
    pub key: String,
    /// Valeurs de la plus ancienne à la plus récente ; `None` = mesure impossible (compteur remis à zéro, carte disparue…).
    pub points: VecDeque<Option<f64>>,
    known: u64,
    sum: f64,
    lowest: f64,
    peak: f64,
}

impl Series {
    fn new(part: Part, key: &str) -> Self {
        Series { part, key: key.to_string(), points: VecDeque::new(), known: 0, sum: 0.0, lowest: f64::MAX, peak: 0.0 }
    }

    fn push(&mut self, value: Option<f64>, capacity: usize) {
        if let Some(v) = value {
            self.known += 1;
            self.sum += v;
            self.lowest = self.lowest.min(v);
            self.peak = self.peak.max(v);
        }
        self.points.push_back(value);
        while self.points.len() > capacity {
            self.points.pop_front();
        }
    }

    fn reset(&mut self) {
        *self = Series::new(self.part, &self.key.clone());
    }

    pub fn kind(&self) -> Kind {
        self.part.kind()
    }

    /// Dernière mesure (`None` si la dernière a échoué ou s'il n'y en a pas encore).
    pub fn last(&self) -> Option<f64> {
        self.points.back().copied().flatten()
    }

    pub fn mean(&self) -> Option<f64> {
        (self.known > 0).then(|| self.sum / self.known as f64)
    }

    pub fn lowest(&self) -> Option<f64> {
        (self.known > 0).then_some(self.lowest)
    }

    pub fn peak(&self) -> Option<f64> {
        (self.known > 0).then_some(self.peak)
    }

    /// Nombre de mesures réussies depuis le début (ou depuis « Vider »).
    pub fn known(&self) -> u64 {
        self.known
    }
}

/// Compteurs cumulés d'un relevé, par identifiant : (lu, écrit) pour les disques, (reçu, émis) pour les cartes.
#[derive(Debug, Clone, Default)]
struct Counters {
    disks: HashMap<String, (u64, u64)>,
    nets: HashMap<String, (u64, u64)>,
}

impl Counters {
    fn of(reading: &Reading) -> Self {
        Counters {
            disks: reading.disks.iter().map(|d| (d.id.clone(), (d.read_total, d.written_total))).collect(),
            nets: reading.nets.iter().map(|n| (n.id.clone(), (n.received_total, n.sent_total))).collect(),
        }
    }
}

/// Débit entre deux relevés d'un compteur cumulé ; `None` si le temps n'a pas avancé ou si le compteur a reculé (remis à zéro).
pub fn rate(now: u64, before: u64, seconds: f64) -> Option<f64> {
    (seconds > 0.0 && now >= before).then(|| (now - before) as f64 / seconds)
}

/// `used` sur `total` en pourcentage ; `None` si le total est inconnu.
pub fn percent(used: u64, total: u64) -> Option<f64> {
    (total > 0).then(|| (used as f64 / total as f64 * 100.0).clamp(0.0, 100.0))
}

#[derive(Debug, Clone)]
pub struct Model {
    pub series: Vec<Series>,
    /// Heure (texte) de chaque mesure, alignée à droite sur les courbes : une courbe née plus tard a moins de points.
    pub stamps: VecDeque<String>,
    /// Mesures prises depuis le début (ou depuis « Vider »).
    pub samples: u64,
    /// Secondes entre deux mesures (sert à dire « il y a 10 min » sous la courbe).
    pub interval: f64,
    /// Dernier relevé complet (modèle du processeur, cœurs, espace disque…).
    pub last: Option<Reading>,
    previous: Option<(f64, Counters)>,
    /// Compteurs au début de la session : le volume échangé pendant la session s'en déduit.
    base: Counters,
    /// Mesures gardées par courbe.
    capacity: usize,
    /// Seuils d'alerte et alertes déclenchées.
    pub alarm: Alarm,
}

impl Model {
    pub fn new(interval: f64) -> Self {
        Model { series: Vec::new(), stamps: VecDeque::new(), samples: 0, interval, last: None, previous: None, base: Counters::default(), capacity: HISTORY, alarm: Alarm::default() }
    }

    /// Le même modèle avec un historique plus long et des seuils d'alerte.
    pub fn with(mut self, minutes: f64, limits: Limits) -> Self {
        self.capacity = capacity(minutes, self.interval);
        self.alarm = Alarm::new(limits);
        self
    }

    /// Un relevé de plus, pris à l'instant `at` (secondes depuis le début). Le tout premier ne sert que de point de départ
    /// (il n'y a pas de débit sans relevé précédent, et le processeur n'a pas de valeur avant le deuxième).
    pub fn feed(&mut self, reading: Reading, at: f64, stamp: &str) {
        let counters = Counters::of(&reading);
        let Some((before_at, before)) = self.previous.replace((at, counters.clone())) else {
            self.base = counters;
            self.last = Some(reading);
            return;
        };
        let seconds = at - before_at;
        // Un disque ou une carte apparu en cours de route : son volume de session part de son premier relevé, pas du démarrage de la machine.
        for (id, counts) in &counters.disks {
            self.base.disks.entry(id.clone()).or_insert(*counts);
        }
        for (id, counts) in &counters.nets {
            self.base.nets.entry(id.clone()).or_insert(*counts);
        }
        let mut touched: HashSet<usize> = HashSet::new();
        self.record(Part::Cpu, "", Some(reading.cpu), &mut touched);
        self.record(Part::Memory, "", percent(reading.memory_used, reading.memory_total), &mut touched);
        if reading.swap_total > 0 {
            self.record(Part::Swap, "", percent(reading.swap_used, reading.swap_total), &mut touched);
        }
        for disk in &reading.disks {
            // Un disque qui n'a jamais rien lu ni écrit (ou dont le système ne donne aucun compteur, comme un montage réseau
            // ou FUSE) n'est pas listé : il apparaît dès le premier octet. Un disque apparu entre deux relevés n'a pas de
            // point de départ : sa courbe commence au relevé suivant.
            let used = disk.read_total > 0 || disk.written_total > 0;
            if let (true, Some(&(read, written))) = (used, before.disks.get(&disk.id)) {
                self.record(Part::DiskRead, &disk.id, rate(disk.read_total, read, seconds), &mut touched);
                self.record(Part::DiskWrite, &disk.id, rate(disk.written_total, written, seconds), &mut touched);
            }
        }
        for net in &reading.nets {
            // Une carte qui n'a jamais rien transporté n'est pas listée : elle apparaît dès le premier octet.
            let used = net.received_total > 0 || net.sent_total > 0;
            if let (true, Some(&(received, sent))) = (used, before.nets.get(&net.id)) {
                self.record(Part::NetDown, &net.id, rate(net.received_total, received, seconds), &mut touched);
                self.record(Part::NetUp, &net.id, rate(net.sent_total, sent, seconds), &mut touched);
            }
        }
        // Une courbe qui n'a rien reçu cette fois (carte débranchée, disque retiré) reçoit un trou : les courbes restent alignées.
        for (index, series) in self.series.iter_mut().enumerate() {
            if !touched.contains(&index) {
                series.push(None, self.capacity);
            }
        }
        self.stamps.push_back(stamp.to_string());
        while self.stamps.len() > self.capacity {
            self.stamps.pop_front();
        }
        self.samples += 1;
        self.last = Some(reading);
        let mut alarm = std::mem::take(&mut self.alarm);
        for series in &self.series {
            alarm.check(series, &view::label(self, series), at, stamp);
        }
        self.alarm = alarm;
    }

    fn record(&mut self, part: Part, key: &str, value: Option<f64>, touched: &mut HashSet<usize>) {
        let index = match self.series.iter().position(|s| s.part == part && s.key == key) {
            Some(i) => i,
            None => {
                self.series.push(Series::new(part, key));
                self.series.len() - 1
            }
        };
        touched.insert(index);
        self.series[index].push(value, self.capacity);
    }

    /// Remet à zéro les courbes, les statistiques et le volume de la session (les compteurs de référence repartent du dernier relevé).
    pub fn clear(&mut self) {
        for series in &mut self.series {
            series.reset();
        }
        self.stamps.clear();
        self.alarm.clear();
        self.samples = 0;
        if let Some((_, counters)) = &self.previous {
            self.base = counters.clone();
        }
    }

    /// Octets (lus, écrits) par un disque depuis le début de la session.
    pub fn disk_volume(&self, id: &str) -> Option<(u64, u64)> {
        let (read, written) = *self.base.disks.get(id)?;
        let now = self.last.as_ref()?.disks.iter().find(|d| d.id == id)?;
        Some((now.read_total.saturating_sub(read), now.written_total.saturating_sub(written)))
    }

    /// Octets (reçus, émis) par une carte depuis le début de la session.
    pub fn net_volume(&self, id: &str) -> Option<(u64, u64)> {
        let (received, sent) = *self.base.nets.get(id)?;
        let now = self.last.as_ref()?.nets.iter().find(|n| n.id == id)?;
        Some((now.received_total.saturating_sub(received), now.sent_total.saturating_sub(sent)))
    }
}
