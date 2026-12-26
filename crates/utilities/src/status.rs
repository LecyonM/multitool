//! État de la machine en direct pour le tableau de bord : processeur, mémoire, disques, réseau, durée d'activité.
//! Lecture seule, sans droits administrateur. Le moniteur garde ses relevés précédents : l'utilisation du
//! processeur et le débit réseau se calculent entre deux appels successifs.

use std::time::Instant;

use serde::Serialize;
use sysinfo::{Disks, Networks, System};

/// Un disque ou une partition monté.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct DiskStatus {
    pub name: String,
    pub mount: String,
    pub total: u64,
    pub free: u64,
}

/// Un relevé de l'état de la machine.
#[derive(Debug, Clone, Serialize)]
pub struct MachineStatus {
    pub host: String,
    pub os: String,
    pub cpu_percent: f32,
    pub cpu_count: usize,
    pub memory_used: u64,
    pub memory_total: u64,
    /// Débit reçu / émis en octets par seconde, toutes cartes confondues (0 au premier relevé).
    pub net_down: u64,
    pub net_up: u64,
    pub uptime_seconds: u64,
    pub disks: Vec<DiskStatus>,
}

pub struct StatusMonitor {
    system: System,
    networks: Networks,
    last_net: Option<(Instant, u64, u64)>,
}

impl Default for StatusMonitor {
    fn default() -> Self {
        Self::new()
    }
}

impl StatusMonitor {
    pub fn new() -> Self {
        let mut system = System::new();
        system.refresh_cpu_usage(); // premier relevé : sert de base au calcul du suivant
        Self {
            system,
            networks: Networks::new_with_refreshed_list(),
            last_net: None,
        }
    }

    /// Relève l'état de la machine (processeur, mémoire, débit réseau) ; le débit se calcule par rapport au relevé précédent.
    pub fn sample(&mut self) -> MachineStatus {
        self.system.refresh_cpu_usage();
        self.system.refresh_memory();
        self.networks.refresh(true);

        let (received, sent) = self
            .networks
            .iter()
            .fold((0u64, 0u64), |(r, s), (_, data)| {
                (r + data.total_received(), s + data.total_transmitted())
            });
        let now = Instant::now();
        let (net_down, net_up) = match self.last_net {
            Some((at, r0, s0)) => {
                let seconds = now.duration_since(at).as_secs_f64().max(0.001);
                (
                    (received.saturating_sub(r0) as f64 / seconds) as u64,
                    (sent.saturating_sub(s0) as f64 / seconds) as u64,
                )
            }
            None => (0, 0),
        };
        self.last_net = Some((now, received, sent));

        MachineStatus {
            host: System::host_name().unwrap_or_default(),
            os: [System::name(), System::os_version()]
                .into_iter()
                .flatten()
                .collect::<Vec<_>>()
                .join(" "),
            cpu_percent: self.system.global_cpu_usage(),
            cpu_count: self.system.cpus().len(),
            memory_used: self.system.used_memory(),
            memory_total: self.system.total_memory(),
            net_down,
            net_up,
            uptime_seconds: System::uptime(),
            disks: disk_list(),
        }
    }
}

/// `true` pour un système de fichiers qui n'est pas un vrai disque (mémoire, images empilées…) ; `fs` est en minuscules.
pub(crate) fn is_pseudo_fs(fs: &str) -> bool {
    matches!(
        fs,
        "tmpfs" | "devtmpfs" | "overlay" | "squashfs" | "efivarfs" | "ramfs"
    )
}

/// Disques réels, sans doublons ni pseudo-systèmes de fichiers (tmpfs, overlay…).
fn disk_list() -> Vec<DiskStatus> {
    let mut list: Vec<DiskStatus> = Vec::new();
    for disk in Disks::new_with_refreshed_list().list() {
        let total = disk.total_space();
        let fs = disk.file_system().to_string_lossy().to_lowercase();
        if total == 0 || is_pseudo_fs(&fs) {
            continue;
        }
        let name = disk.name().to_string_lossy().to_string();
        let item = DiskStatus {
            name,
            mount: disk.mount_point().to_string_lossy().to_string(),
            total,
            free: disk.available_space(),
        };
        // Un même volume monté à plusieurs endroits (bind mounts) n'est listé qu'une fois.
        if !list
            .iter()
            .any(|d| d.name == item.name && d.total == item.total && !item.name.is_empty())
        {
            list.push(item);
        }
    }
    list
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sample_reports_plausible_values() {
        let mut monitor = StatusMonitor::new();
        let first = monitor.sample();
        assert!(first.memory_total > 0 && first.memory_used <= first.memory_total);
        assert!(first.cpu_count > 0);
        assert_eq!(
            (first.net_down, first.net_up),
            (0, 0),
            "pas de débit sans relevé précédent"
        );
        std::thread::sleep(std::time::Duration::from_millis(250));
        let second = monitor.sample();
        assert!((0.0..=100.0).contains(&second.cpu_percent));
        for disk in second.disks {
            assert!(disk.free <= disk.total);
        }
    }
}
