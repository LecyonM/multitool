//! « Fiche de la machine » : système, processeur, mémoire, disques (place libre), températures.
//! Lecture seule, sans droits administrateur ; le résultat s'exporte en PDF.

use multitool_core::{format_size, Field, Grid, Input, Output, Registry, Utility, UtilityError, UtilityInfo};
use sysinfo::{Components, DiskKind, Disks, System};

pub fn register(registry: &mut Registry) {
    registry.register(Box::new(MachineInfo));
}

pub struct MachineInfo;

impl Utility for MachineInfo {
    fn info(&self) -> UtilityInfo {
        UtilityInfo::new(
            "machine_info",
            "Fiche de la machine",
            "Résume votre ordinateur : système, processeur, mémoire, disques et place libre, températures. Exportable en PDF.",
            "Système",
        ).order(10)
    }

    fn fields(&self) -> Vec<Field> {
        Vec::new()
    }

    fn run(&self, _input: &Input) -> Result<Output, UtilityError> {
        Ok(describe())
    }
}

fn percent(part: u64, total: u64) -> String {
    (part * 100).checked_div(total).map_or("—".into(), |p| format!("{p} %"))
}

fn duration_text(seconds: u64) -> String {
    let (days, hours, minutes) = (seconds / 86_400, seconds % 86_400 / 3600, seconds % 3600 / 60);
    match (days, hours) {
        (0, 0) => format!("{minutes} min"),
        (0, _) => format!("{hours} h {minutes:02} min"),
        _ => format!("{days} j {hours} h {minutes:02} min"),
    }
}

pub fn describe() -> Output {
    let mut system = System::new_all();
    system.refresh_cpu_all();
    let cpus = system.cpus();
    let brand = cpus.first().map(|c| c.brand().trim().to_string()).filter(|b| !b.is_empty());
    let mhz = cpus.iter().map(|c| c.frequency()).max().unwrap_or(0);
    let logical = cpus.len();
    let physical = system.physical_core_count();
    let os = [System::name(), System::os_version()]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>()
        .join(" ");
    let total = system.total_memory();
    let used = system.used_memory();

    let mut rows: Vec<(String, String)> = vec![
        ("Nom de la machine".into(), System::host_name().unwrap_or_else(|| "inconnu".into())),
        ("Système".into(), if os.is_empty() { "inconnu".into() } else { os }),
        ("Version du noyau".into(), System::kernel_version().unwrap_or_else(|| "inconnue".into())),
        ("Architecture".into(), System::cpu_arch()),
        ("Allumée depuis".into(), duration_text(System::uptime())),
        ("Processeur".into(), brand.unwrap_or_else(|| "inconnu".into())),
        (
            "Cœurs".into(),
            match physical {
                Some(p) => format!("{p} physiques, {logical} logiques"),
                None => format!("{logical} logiques"),
            },
        ),
    ];
    if mhz > 0 {
        rows.push(("Fréquence".into(), format!("{:.2} GHz", mhz as f64 / 1000.0).replace('.', ",")));
    }
    rows.push(("Mémoire (RAM)".into(), format!("{} au total, {} utilisés ({})", format_size(total), format_size(used), percent(used, total))));
    if system.total_swap() > 0 {
        rows.push(("Mémoire d'échange".into(), format!("{} au total, {} utilisés", format_size(system.total_swap()), format_size(system.used_swap()))));
    }

    let mut disks_grid = Grid::new(&["Disque", "Emplacement", "Type", "Système de fichiers", "Total", "Libre", "Occupé"]);
    let disks = Disks::new_with_refreshed_list();
    let mut listed: Vec<_> = disks.list().iter().filter(|d| d.total_space() > 0).collect();
    listed.sort_by_key(|d| d.mount_point().to_path_buf());
    for disk in listed {
        let kind = match disk.kind() {
            DiskKind::SSD => "SSD",
            DiskKind::HDD => "Disque dur",
            _ => "—",
        };
        let name = disk.name().to_string_lossy().into_owned();
        let removable = if disk.is_removable() { " (amovible)" } else { "" };
        disks_grid.push(vec![
            if name.is_empty() { "(sans nom)".into() } else { name },
            disk.mount_point().display().to_string(),
            format!("{kind}{removable}"),
            disk.file_system().to_string_lossy().into_owned(),
            format_size(disk.total_space()),
            format_size(disk.available_space()),
            percent(disk.total_space() - disk.available_space(), disk.total_space()),
        ]);
    }

    let components = Components::new_with_refreshed_list();
    let temps: Vec<String> = components
        .list()
        .iter()
        .filter_map(|c| c.temperature().filter(|t| t.is_finite() && *t > 0.0).map(|t| format!("{} : {t:.0} °C", c.label())))
        .collect();
    let mut text = String::new();
    if temps.is_empty() {
        text.push_str("Températures : non disponibles sur ce système (Windows ne les expose pas sans pilote dédié).");
    } else {
        text.push_str("Températures :\n");
        for line in temps.iter().take(12) {
            text.push_str(&format!("  {line}\n"));
        }
    }
    Output::table(rows).with_grid(disks_grid).with_text(text.trim_end())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_sheet_describes_this_machine() {
        let output = describe();
        let get = |label: &str| output.table.iter().find(|e| e.label == label).map(|e| e.value.clone());
        assert!(get("Processeur").is_some());
        assert!(get("Mémoire (RAM)").unwrap().contains("utilisés"));
        assert!(get("Cœurs").unwrap().contains("logiques"));
        let grid = output.grid.unwrap();
        assert_eq!(grid.columns.len(), 7);
        assert!(grid.rows.iter().all(|r| r.len() == 7));
        assert!(!output.text.is_empty());
    }

    #[test]
    fn durations_and_percentages_read_well() {
        assert_eq!(duration_text(59), "0 min");
        assert_eq!(duration_text(3 * 3600 + 5 * 60), "3 h 05 min");
        assert_eq!(duration_text(2 * 86_400 + 3600), "2 j 1 h 00 min");
        assert_eq!(percent(1, 4), "25 %");
        assert_eq!(percent(0, 0), "—");
    }
}
