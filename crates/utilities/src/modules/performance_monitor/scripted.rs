//! Relevés écrits d'avance : pour les tests, et — avec la fonctionnalité `uninstaller-fixture` — pour une démonstration
//! reproductible de l'application (variable `MULTITOOL_PERF_FIXTURE`). Jamais utilisés dans les installateurs.

use super::probe::{Probe, Reading};
#[cfg(feature = "uninstaller-fixture")]
use super::probe::{DiskReading, NetReading};

/// Rejoue une suite de relevés, puis répète le dernier.
#[cfg(test)]
pub struct Scripted {
    readings: Vec<Reading>,
    next: usize,
}

#[cfg(test)]
impl Scripted {
    pub fn new(readings: Vec<Reading>) -> Self {
        Scripted { readings, next: 0 }
    }
}

#[cfg(test)]
impl Probe for Scripted {
    fn read(&mut self) -> Reading {
        let index = self.next.min(self.readings.len().saturating_sub(1));
        self.next += 1;
        self.readings.get(index).cloned().unwrap_or_default()
    }
}

/// Machine de démonstration : charge qui monte et redescend, mémoire qui grimpe lentement, un disque qui écrit par
/// rafales, une carte réseau qui reçoit beaucoup plus qu'elle n'émet. Les compteurs cumulés avancent de `step` secondes
/// à chaque relevé (l'intervalle choisi), donc les débits mesurés sont ceux du scénario.
#[cfg(feature = "uninstaller-fixture")]
pub struct Demo {
    step: f64,
    count: u64,
    disk: (f64, f64),
    net: (f64, f64),
}

#[cfg(feature = "uninstaller-fixture")]
impl Demo {
    pub fn new(step: f64) -> Self {
        Demo { step, count: 0, disk: (4.0e9, 9.0e9), net: (2.0e10, 3.0e9) }
    }
}

#[cfg(feature = "uninstaller-fixture")]
impl Probe for Demo {
    fn read(&mut self) -> Reading {
        let t = self.count as f64;
        self.count += 1;
        let wave = |period: f64, phase: f64| ((t / period + phase).sin() + 1.0) / 2.0;
        let cores: Vec<f64> = (0..4).map(|i| (12.0 + 70.0 * wave(9.0 + i as f64 * 2.0, i as f64)).clamp(0.0, 100.0)).collect();
        let cpu = cores.iter().sum::<f64>() / cores.len() as f64;
        let burst = if (self.count / 14) % 3 == 1 { 1.0 } else { 0.08 };
        self.disk.0 += (6.0e6 + 4.0e6 * wave(5.0, 0.0)) * burst * self.step;
        self.disk.1 += (45.0e6 * burst + 2.0e6) * self.step;
        self.net.0 += (1.8e6 + 2.2e6 * wave(11.0, 1.0)) * self.step;
        self.net.1 += (0.25e6 + 0.2e6 * wave(7.0, 2.0)) * self.step;
        let gib = 1024u64 * 1024 * 1024;
        Reading {
            cpu,
            cores,
            cpu_name: "Processeur de démonstration".into(),
            memory_used: 9 * gib + (t * 3.0e6) as u64,
            memory_total: 16 * gib,
            memory_available: 6 * gib,
            swap_used: gib / 4,
            swap_total: 2 * gib,
            disks: vec![DiskReading {
                id: "nvme0n1p2".into(),
                name: "/dev/nvme0n1p2".into(),
                mounts: vec!["/".into()],
                file_system: "ext4".into(),
                total: 500 * gib,
                available: 180 * gib,
                read_total: self.disk.0 as u64,
                written_total: self.disk.1 as u64,
            }],
            nets: vec![NetReading { id: "enp3s0".into(), received_total: self.net.0 as u64, sent_total: self.net.1 as u64 }],
        }
    }
}
