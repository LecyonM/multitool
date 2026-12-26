//! Ce que le système dit à un instant donné : processeur, mémoire, disques, cartes réseau.
//!
//! `Probe` est la frontière avec le système : le vrai relevé (`SysProbe`, bibliothèque `sysinfo`) et des relevés
//! écrits d'avance (`scripted.rs`) pour les tests et la démonstration y sont interchangeables.

use sysinfo::{DiskRefreshKind, Disks, Networks, System};

use crate::status::is_pseudo_fs;

/// Un disque (ou un volume) vu à un instant. Les compteurs d'octets sont **cumulés** (depuis le démarrage du système
/// d'exploitation) : c'est le modèle qui en tire un débit entre deux relevés.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DiskReading {
    /// Identifiant stable : périphérique (Linux, macOS) ou point de montage (Windows).
    pub id: String,
    /// Nom du périphérique ou du volume, tel que le système le donne (peut être vide).
    pub name: String,
    /// Points de montage (plusieurs si le même volume est monté à plusieurs endroits).
    pub mounts: Vec<String>,
    pub file_system: String,
    pub total: u64,
    pub available: u64,
    pub read_total: u64,
    pub written_total: u64,
}

/// Une carte réseau vue à un instant, compteurs cumulés.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NetReading {
    pub id: String,
    pub received_total: u64,
    pub sent_total: u64,
}

/// Un relevé complet.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Reading {
    /// Utilisation globale du processeur, en pourcentage de 0 à 100.
    pub cpu: f64,
    /// Utilisation de chaque cœur logique, en pourcentage.
    pub cores: Vec<f64>,
    pub cpu_name: String,
    pub memory_used: u64,
    pub memory_total: u64,
    pub memory_available: u64,
    pub swap_used: u64,
    pub swap_total: u64,
    pub disks: Vec<DiskReading>,
    pub nets: Vec<NetReading>,
}

/// Source de relevés. `read` est appelé à intervalle régulier, toujours depuis le même fil.
pub trait Probe: Send {
    fn read(&mut self) -> Reading;
}

/// `true` pour l'interface « boucle locale » (`lo`, `lo0`, « Loopback Pseudo-Interface 1 »…), qui ne mesure pas le réseau.
pub fn is_loopback(name: &str) -> bool {
    let lower = name.to_lowercase();
    lower == "lo" || lower == "lo0" || lower.contains("loopback")
}

/// Le vrai système, lu avec `sysinfo`.
pub struct SysProbe {
    system: System,
    disks: Disks,
    networks: Networks,
    reads: u64,
}

/// L'espace libre bouge lentement et coûte un appel système par volume : relevé toutes les 10 lectures seulement.
const STORAGE_EVERY: u64 = 10;

impl SysProbe {
    pub fn new() -> Self {
        let mut system = System::new();
        // Premier relevé du processeur : il ne sert que de point de départ au suivant (sans lui, la première valeur serait 0).
        system.refresh_cpu_usage();
        system.refresh_memory();
        SysProbe {
            system,
            disks: Disks::new_with_refreshed_list_specifics(DiskRefreshKind::nothing().with_storage().with_io_usage()),
            networks: Networks::new_with_refreshed_list(),
            reads: 0,
        }
    }
}

impl Default for SysProbe {
    fn default() -> Self {
        Self::new()
    }
}

impl Probe for SysProbe {
    fn read(&mut self) -> Reading {
        self.reads += 1;
        self.system.refresh_cpu_usage();
        self.system.refresh_memory();
        let mut kind = DiskRefreshKind::nothing().with_io_usage();
        if self.reads % STORAGE_EVERY == 1 {
            kind = kind.with_storage();
        }
        self.disks.refresh_specifics(true, kind);
        self.networks.refresh(true);
        let cpus = self.system.cpus();
        Reading {
            cpu: f64::from(self.system.global_cpu_usage()).clamp(0.0, 100.0),
            cores: cpus.iter().map(|c| f64::from(c.cpu_usage()).clamp(0.0, 100.0)).collect(),
            cpu_name: cpus.first().map(|c| c.brand().trim().to_string()).unwrap_or_default(),
            memory_used: self.system.used_memory(),
            memory_total: self.system.total_memory(),
            memory_available: self.system.available_memory(),
            swap_used: self.system.used_swap(),
            swap_total: self.system.total_swap(),
            disks: disk_readings(&self.disks),
            nets: net_readings(&self.networks),
        }
    }
}

/// Un disque tel que `sysinfo` le décrit, avant tri et regroupement.
#[derive(Debug, Clone, Default)]
pub struct RawDisk {
    pub name: String,
    pub mount: String,
    /// Système de fichiers, en minuscules.
    pub file_system: String,
    pub total: u64,
    pub available: u64,
    pub read_total: u64,
    pub written_total: u64,
}

/// Disques réels (pas de pseudo-systèmes de fichiers, pas de volume vide), un seul par périphérique même monté à plusieurs
/// endroits, triés par identifiant. `windows` : l'identifiant est le point de montage (le « nom » y est l'étiquette du volume,
/// souvent vide ou identique pour deux lecteurs).
pub fn merge_disks(raw: Vec<RawDisk>, windows: bool) -> Vec<DiskReading> {
    let mut list: Vec<DiskReading> = Vec::new();
    for disk in raw {
        if disk.total == 0 || is_pseudo_fs(&disk.file_system) {
            continue;
        }
        let id = if windows || disk.name.is_empty() { disk.mount.clone() } else { disk.name.clone() };
        if let Some(same) = list.iter_mut().find(|d| d.id == id) {
            same.mounts.push(disk.mount);
            continue;
        }
        list.push(DiskReading {
            id,
            name: disk.name,
            mounts: vec![disk.mount],
            file_system: disk.file_system,
            total: disk.total,
            available: disk.available,
            read_total: disk.read_total,
            written_total: disk.written_total,
        });
    }
    list.sort_by(|a, b| a.id.cmp(&b.id));
    list
}

fn disk_readings(disks: &Disks) -> Vec<DiskReading> {
    let raw = disks
        .list()
        .iter()
        .map(|disk| {
            let usage = disk.usage();
            RawDisk {
                name: disk.name().to_string_lossy().to_string(),
                mount: disk.mount_point().to_string_lossy().to_string(),
                file_system: disk.file_system().to_string_lossy().to_lowercase(),
                total: disk.total_space(),
                available: disk.available_space(),
                read_total: usage.total_read_bytes,
                written_total: usage.total_written_bytes,
            }
        })
        .collect();
    merge_disks(raw, cfg!(windows))
}

/// Cartes réseau sans la boucle locale, triées par nom (la table de `sysinfo` n'a pas d'ordre).
pub fn sorted_nets(items: impl IntoIterator<Item = NetReading>) -> Vec<NetReading> {
    let mut list: Vec<NetReading> = items.into_iter().filter(|n| !is_loopback(&n.id)).collect();
    list.sort_by(|a, b| a.id.cmp(&b.id));
    list
}

fn net_readings(networks: &Networks) -> Vec<NetReading> {
    sorted_nets(networks.iter().map(|(name, data)| NetReading { id: name.clone(), received_total: data.total_received(), sent_total: data.total_transmitted() }))
}
