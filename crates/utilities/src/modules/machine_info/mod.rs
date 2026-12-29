//! « Fiche de la machine » : système, processeur, mémoire, disques (place libre), températures.
//! Lecture seule ; le résultat s'exporte en PDF. Options : santé des disques (S.M.A.R.T., `health.rs`, droits
//! administrateur parfois nécessaires) et mises à jour en attente (`updates.rs`, interroge le système de mise à jour).

mod health;
mod updates;

use std::path::Path;

use multitool_core::i18n::tr;
use multitool_core::tf;
use multitool_core::i18n::LocalDecimal;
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
            tr("Fiche de la machine", "Machine sheet"),
            tr("Résume votre ordinateur : système, processeur, mémoire, disques et place libre, températures, santé des disques (S.M.A.R.T.) et mises à jour en attente. Exportable en PDF.", "Summarises your computer: system, processor, memory, disks and free space, temperatures, disk health (S.M.A.R.T.) and pending updates. Exportable as PDF."),
            "Système",
        ).watchable().order(10)
    }

    fn fields(&self) -> Vec<Field> {
        vec![
            Field::checkbox("smart", tr("Lire la santé des disques (S.M.A.R.T. ; peut demander les droits administrateur)", "Read the disk health (S.M.A.R.T.; may require administrator rights)")).default_value(serde_json::json!(true)),
            Field::checkbox("updates", tr("Chercher les mises à jour en attente (Windows et macOS : jusqu'à une minute)", "Look for pending updates (Windows and macOS: up to a minute)")),
        ]
    }

    fn run(&self, input: &Input) -> Result<Output, UtilityError> {
        Ok(describe_with(Options { smart: input.bool("smart"), updates: input.bool("updates") }))
    }
}

/// Pourcentage arrondi (« — » si le total est nul).
fn percent(part: u64, total: u64) -> String {
    (part * 100).checked_div(total).map_or("—".into(), |p| format!("{p} %"))
}

/// Durée lisible : « 12 min », « 3 h 05 min » ou « 2 j 4 h 10 min ».
fn duration_text(seconds: u64) -> String {
    let (days, hours, minutes) = (seconds / 86_400, seconds % 86_400 / 3600, seconds % 3600 / 60);
    match (days, hours) {
        (0, 0) => tf!("{minutes} min", "{minutes} min"),
        (0, _) => tf!("{hours} h {minutes:02} min", "{hours} h {minutes:02} min"),
        _ => tf!("{days} j {hours} h {minutes:02} min", "{days} d {hours} h {minutes:02} min"),
    }
}

/// Lectures facultatives, plus lentes ou plus délicates que le reste de la fiche.
#[derive(Debug, Default, Clone, Copy)]
pub struct Options {
    pub smart: bool,
    pub updates: bool,
}

/// Fiche de la machine : système, temps de fonctionnement, processeur, mémoire, disques, BIOS, conseils si la mémoire ou un disque est presque plein, puis les lectures facultatives demandées (santé des disques, mises à jour en attente).
pub fn describe_with(options: Options) -> Output {
    let mut system = System::new_all();
    system.refresh_cpu_all();
    let mut rows = system_rows(&system);
    rows.extend(hardware_rows());
    let checks = optional_checks(options, &mut rows);

    let disks = Disks::new_with_refreshed_list();
    let grid = disks_grid(&disks);
    let mut text = checks.text;
    text.push_str(&temperatures_text());
    let advice = advice(
        (system.used_memory() * 100).checked_div(system.total_memory()).unwrap_or(0),
        System::uptime(),
        disks.list().iter().filter(|d| d.total_space() > 0 && !d.is_removable()).map(|d| (d.mount_point().display().to_string(), d.available_space() * 100 / d.total_space())).collect(),
        rows.iter().find(|(k, _)| k == tr("Batterie (santé)", "Battery (health)")).and_then(|(_, v)| v.split(' ').next().and_then(|n| n.trim_end_matches('%').parse().ok())),
    );
    let advice: Vec<String> = advice.into_iter().chain(checks.advice).collect();
    if !advice.is_empty() {
        text.push_str(tr("\n\nÀ surveiller :\n", "\n\nTo watch:\n"));
        for a in &advice {
            text.push_str(&format!("  • {a}\n"));
        }
    }
    Output::table(rows).with_grid(grid).with_text(text.trim_end())
}

/// Identité de la machine, processeur et mémoire.
fn system_rows(system: &System) -> Vec<(String, String)> {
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
        (tr("Nom de la machine", "Machine name").into(), System::host_name().unwrap_or_else(|| tr("inconnu", "unknown").into())),
        (tr("Système", "System").into(), if os.is_empty() { tr("inconnu", "unknown").into() } else { os }),
        (tr("Version du noyau", "Kernel version").into(), System::kernel_version().unwrap_or_else(|| tr("inconnue", "unknown").into())),
        (tr("Architecture", "Architecture").into(), System::cpu_arch()),
        (tr("Allumée depuis", "Powered on for").into(), duration_text(System::uptime())),
        (tr("Processeur", "Processor").into(), brand.unwrap_or_else(|| tr("inconnu", "unknown").into())),
        (
            tr("Cœurs", "Cores").into(),
            match physical {
                Some(p) => tf!("{p} physiques, {logical} logiques", "{p} physical, {logical} logical"),
                None => tf!("{logical} logiques", "{logical} logical"),
            },
        ),
    ];
    if mhz > 0 {
        rows.push((tr("Fréquence", "Frequency").into(), format!("{:.2} GHz", mhz as f64 / 1000.0).local_decimal()));
    }
    rows.push((tr("Mémoire (RAM)", "Memory (RAM)").into(), tf!("{} au total, {} utilisés ({})", "{} in total, {} used ({})", format_size(total), format_size(used), percent(used, total))));
    if system.total_swap() > 0 {
        rows.push((tr("Mémoire d'échange", "Swap memory").into(), tf!("{} au total, {} utilisés", "{} in total, {} used", format_size(system.total_swap()), format_size(system.used_swap()))));
    }
    rows
}

/// Ce que rapportent les contrôles facultatifs (santé des disques, mises à jour) en plus des lignes du tableau.
struct OptionalChecks {
    /// Conseils à ajouter à la liste « À surveiller ».
    advice: Vec<String>,
    /// Texte à placer avant les températures.
    text: String,
}

/// Lance les contrôles demandés et ajoute leurs lignes au tableau.
fn optional_checks(options: Options, rows: &mut Vec<(String, String)>) -> OptionalChecks {
    let mut checks = OptionalChecks { advice: Vec::new(), text: String::new() };
    if options.smart {
        let found = health::collect();
        for disk in &found.disks {
            rows.push(disk.row());
            checks.advice.extend(disk.advice());
        }
        if let Some(note) = found.note {
            rows.push((tr("Santé des disques", "Disk health").into(), tf!("non lue : {note}", "not read: {note}")));
        }
    }
    if options.updates {
        match updates::collect() {
            Ok(pending) => {
                rows.push((tr("Mises à jour en attente", "Pending updates").into(), pending.summary()));
                checks.advice.extend(pending.advice());
                if pending.total > 0 {
                    checks.text = tf!("Mises à jour en attente :\n{}\n\n", "Pending updates:\n{}\n\n", pending.list(25));
                }
            }
            Err(reason) => rows.push((tr("Mises à jour en attente", "Pending updates").into(), tf!("non lues : {reason}", "not read: {reason}"))),
        }
    }
    checks
}

/// Tableau des disques, triés par point de montage.
fn disks_grid(disks: &Disks) -> Grid {
    let mut grid = Grid::new(&[tr("Disque", "Disk"), tr("Emplacement", "Location"), tr("Type", "Type"), tr("Système de fichiers", "File system"), tr("Total", "Total"), tr("Libre", "Free"), tr("Occupé", "Used")]);
    let mut listed: Vec<_> = disks.list().iter().filter(|d| d.total_space() > 0).collect();
    listed.sort_by_key(|d| d.mount_point().to_path_buf());
    for disk in listed {
        let kind = match disk.kind() {
            DiskKind::SSD => "SSD",
            DiskKind::HDD => tr("Disque dur", "Hard disk"),
            _ => "—",
        };
        let name = disk.name().to_string_lossy().into_owned();
        let removable = if disk.is_removable() { tr(" (amovible)", " (removable)") } else { "" };
        grid.push(vec![
            if name.is_empty() { tr("(sans nom)", "(no name)").into() } else { name },
            disk.mount_point().display().to_string(),
            format!("{kind}{removable}"),
            disk.file_system().to_string_lossy().into_owned(),
            format_size(disk.total_space()),
            format_size(disk.available_space()),
            percent(disk.total_space() - disk.available_space(), disk.total_space()),
        ]);
    }
    grid
}

/// Températures relevées par le système, ou la raison de leur absence.
fn temperatures_text() -> String {
    let components = Components::new_with_refreshed_list();
    let temps: Vec<String> = components
        .list()
        .iter()
        .filter_map(|c| c.temperature().filter(|t| t.is_finite() && *t > 0.0).map(|t| tf!("{} : {t:.0} °C", "{}: {t:.0} °C", c.label())))
        .collect();
    if temps.is_empty() {
        return tr("Températures : non disponibles sur ce système (Windows ne les expose pas sans pilote dédié).", "Temperatures: not available on this system (Windows does not expose them without a dedicated driver).").to_string();
    }
    let mut text = String::from(tr("Températures :\n", "Temperatures:\n"));
    for line in temps.iter().take(12) {
        text.push_str(&format!("  {line}\n"));
    }
    text
}

/// Constats utiles à partir des mesures : mémoire, disques presque pleins, longue durée sans redémarrage, batterie usée.
pub fn advice(ram_percent: u64, uptime: u64, disks_free_percent: Vec<(String, u64)>, battery_health: Option<u64>) -> Vec<String> {
    let mut out = Vec::new();
    if ram_percent >= 90 {
        out.push(tf!("Mémoire utilisée à {ram_percent} % : fermez des programmes ou envisagez plus de RAM.", "Memory used at {ram_percent} %: close programs or consider more RAM."));
    }
    for (mount, free) in disks_free_percent {
        if free < 10 {
            out.push(tf!("Disque {mount} presque plein ({free} % libre) : libérez de la place (voir « Espace disque » et « Nettoyeur de fichiers temporaires »).", "Disk {mount} almost full ({free} % free): free up some space (see “Disk space” and “Temporary files cleaner”)."));
        }
    }
    if uptime > 30 * 86_400 {
        out.push(tf!("Pas de redémarrage depuis {} jours : les mises à jour du système sont peut-être en attente.", "No restart for {} days: system updates may be pending.", uptime / 86_400));
    }
    if let Some(health) = battery_health.filter(|h| *h < 60) {
        out.push(tf!("Batterie usée ({health} % de sa capacité d'origine) : pensez à la remplacer.", "Worn battery ({health} % of its original capacity): consider replacing it."));
    }
    out
}

/// Carte mère, BIOS et batterie, quand le système les expose.
fn hardware_rows() -> Vec<(String, String)> {
    #[cfg(target_os = "linux")]
    {
        let mut rows = linux_dmi_rows(Path::new("/sys/class/dmi/id"));
        rows.extend(linux_battery_rows(Path::new("/sys/class/power_supply")));
        rows
    }
    #[cfg(windows)]
    {
        windows_rows()
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let _ = Path::new("");
        Vec::new()
    }
}

/// Contenu d'un petit fichier sans espaces autour ; `None` s'il est absent ou vide.
fn read_trimmed(path: &Path) -> Option<String> {
    std::fs::read_to_string(path).ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

/// Constructeur, modèle et BIOS d'après `/sys/class/dmi/id`.
pub fn linux_dmi_rows(dir: &Path) -> Vec<(String, String)> {
    let get = |name: &str| read_trimmed(&dir.join(name));
    let mut rows = Vec::new();
    let model = [get("sys_vendor"), get("product_name")].into_iter().flatten().collect::<Vec<_>>().join(" ");
    if !model.is_empty() {
        rows.push((tr("Modèle", "Model").to_string(), model));
    }
    if let Some(board) = get("board_name") {
        rows.push((tr("Carte mère", "Motherboard").to_string(), [get("board_vendor"), Some(board)].into_iter().flatten().collect::<Vec<_>>().join(" ")));
    }
    if let Some(version) = get("bios_version") {
        rows.push((tr("BIOS / UEFI", "BIOS / UEFI").to_string(), format!("{version}{}", get("bios_date").map_or(String::new(), |d| tf!(" du {d}", " dated {d}")))));
    }
    rows
}

/// État de la première batterie de `/sys/class/power_supply` : charge, état et santé (capacité actuelle / d'origine).
pub fn linux_battery_rows(dir: &Path) -> Vec<(String, String)> {
    let Ok(entries) = std::fs::read_dir(dir) else { return Vec::new() };
    let mut names: Vec<_> = entries.flatten().map(|e| e.path()).filter(|p| read_trimmed(&p.join("type")).as_deref() == Some("Battery")).collect();
    names.sort();
    let Some(path) = names.first() else { return Vec::new() };
    let number = |name: &str| read_trimmed(&path.join(name)).and_then(|s| s.parse::<f64>().ok());
    let mut rows = Vec::new();
    if let Some(level) = number("capacity") {
        let status = match read_trimmed(&path.join("status")).as_deref() {
            Some("Charging") => tr("en charge", "charging"),
            Some("Discharging") => tr("sur batterie", "on battery"),
            Some("Full") => tr("pleine", "full"),
            _ => tr("état inconnu", "unknown state"),
        };
        rows.push((tr("Batterie", "Battery").to_string(), tf!("{level:.0} % ({status})", "{level:.0} % ({status})")));
    }
    let full = number("energy_full").or_else(|| number("charge_full"));
    let design = number("energy_full_design").or_else(|| number("charge_full_design"));
    if let (Some(full), Some(design)) = (full, design) {
        if design > 0.0 {
            rows.push((tr("Batterie (santé)", "Battery (health)").to_string(), tf!("{:.0} % de la capacité d'origine", "{:.0} % of the original capacity", (full / design * 100.0).min(100.0))));
        }
    }
    if let Some(cycles) = number("cycle_count").filter(|c| *c > 0.0) {
        rows.push((tr("Batterie (cycles)", "Battery (cycles)").to_string(), format!("{cycles:.0}")));
    }
    rows
}

/// Lignes supplémentaires propres à Windows (BIOS, fabricant, modèle…) lues avec PowerShell.
#[cfg(windows)]
fn windows_rows() -> Vec<(String, String)> {
    let script = "$b=Get-CimInstance Win32_BIOS;$s=Get-CimInstance Win32_ComputerSystem;$g=(Get-CimInstance Win32_VideoController|Select-Object -ExpandProperty Name) -join ', ';$bat=Get-CimInstance Win32_Battery|Select-Object -First 1;\"$($s.Manufacturer)|$($s.Model)|$($b.SMBIOSBIOSVersion)|$g|$($bat.EstimatedChargeRemaining)\"";
    let Some(text) = multitool_core::command_text("powershell", &["-NoProfile", "-Command", script]) else { return Vec::new() };
    parse_windows_hardware(&text)
}

/// Lit la ligne `fabricant|modèle|bios|cartes graphiques|charge batterie` produite par PowerShell.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn parse_windows_hardware(text: &str) -> Vec<(String, String)> {
    let parts: Vec<&str> = text.trim().split('|').map(str::trim).collect();
    let mut rows = Vec::new();
    if parts.len() < 5 {
        return rows;
    }
    let model = format!("{} {}", parts[0], parts[1]).trim().to_string();
    if !model.is_empty() {
        rows.push((tr("Modèle", "Model").to_string(), model));
    }
    if !parts[2].is_empty() {
        rows.push((tr("BIOS / UEFI", "BIOS / UEFI").to_string(), parts[2].to_string()));
    }
    if !parts[3].is_empty() {
        rows.push((tr("Carte graphique", "Graphics card").to_string(), parts[3].to_string()));
    }
    if let Ok(level) = parts[4].parse::<u32>() {
        rows.push((tr("Batterie", "Battery").to_string(), format!("{level} %")));
    }
    rows
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_sheet_describes_this_machine() {
        let output = describe_with(Options::default());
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
    fn disk_health_and_updates_appear_only_when_asked() {
        let labels = |o: &Output| o.table.iter().map(|e| e.label.clone()).collect::<Vec<_>>();
        let plain = describe_with(Options::default());
        assert!(!labels(&plain).iter().any(|l| l.starts_with("Santé") || l.starts_with("Mises à jour")));
        // Par l'outil lui-même : sans case cochée dans l'entrée (rapport complet), rien n'est ajouté.
        let by_tool = MachineInfo.run(&Input::new()).unwrap();
        assert!(!labels(&by_tool).iter().any(|l| l.starts_with("Santé") || l.starts_with("Mises à jour")));
        // Demandées : soit les disques, soit la raison pour laquelle on n'a pas pu les lire ; idem pour les mises à jour.
        let asked = describe_with(Options { smart: true, updates: true });
        let value = |label: &str| asked.table.iter().find(|e| e.label.starts_with(label)).map(|e| e.value.clone());
        assert!(value("Santé").is_some(), "{:?}", labels(&asked));
        let updates = value("Mises à jour en attente").expect("ligne des mises à jour");
        assert!(updates.contains("en attente") || updates.starts_with("non lues"), "{updates}");
        assert!(MachineInfo.fields().iter().any(|f| f.id == "smart") && MachineInfo.fields().iter().any(|f| f.id == "updates"));
    }

    #[test]
    fn durations_and_percentages_read_well() {
        assert_eq!(duration_text(59), "0 min");
        assert_eq!(duration_text(3 * 3600 + 5 * 60), "3 h 05 min");
        assert_eq!(duration_text(2 * 86_400 + 3600), "2 j 1 h 00 min");
        assert_eq!(percent(1, 4), "25 %");
        assert_eq!(percent(0, 0), "—");
    }

    #[test]
    fn linux_hardware_files_are_read() {
        let dir = std::env::temp_dir().join(format!("multitool-hw-{}", std::process::id()));
        let dmi = dir.join("dmi");
        let bat = dir.join("power").join("BAT0");
        std::fs::create_dir_all(&dmi).unwrap();
        std::fs::create_dir_all(&bat).unwrap();
        for (f, v) in [("sys_vendor", "LENOVO"), ("product_name", "ThinkPad X1"), ("bios_version", "N3J"), ("bios_date", "03/02/2024")] {
            std::fs::write(dmi.join(f), format!("{v}\n")).unwrap();
        }
        for (f, v) in [("type", "Battery"), ("capacity", "80"), ("status", "Discharging"), ("energy_full", "40000"), ("energy_full_design", "50000"), ("cycle_count", "312")] {
            std::fs::write(bat.join(f), format!("{v}\n")).unwrap();
        }
        let rows = linux_dmi_rows(&dmi);
        assert_eq!(rows[0], ("Modèle".to_string(), "LENOVO ThinkPad X1".to_string()));
        assert!(rows.iter().any(|(k, v)| k == "BIOS / UEFI" && v.contains("03/02/2024")));
        let battery = linux_battery_rows(&dir.join("power"));
        assert!(battery.iter().any(|(k, v)| k == "Batterie" && v == "80 % (sur batterie)"));
        assert!(battery.iter().any(|(k, v)| k == "Batterie (santé)" && v.starts_with("80 %")));
        assert!(linux_dmi_rows(&dir.join("absent")).is_empty());
        assert!(linux_battery_rows(&dir.join("absent")).is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn advice_and_windows_output_are_handled() {
        assert!(advice(50, 3600, vec![("/".into(), 40)], Some(90)).is_empty());
        let all = advice(95, 40 * 86_400, vec![("C:".into(), 5)], Some(45));
        assert_eq!(all.len(), 4);
        let rows = parse_windows_hardware("Dell Inc.|XPS 13|1.2.3|Intel UHD, NVIDIA RTX|87");
        assert_eq!(rows[0].1, "Dell Inc. XPS 13");
        assert!(rows.iter().any(|(k, v)| k == "Carte graphique" && v.contains("NVIDIA")));
        assert!(rows.iter().any(|(k, v)| k == "Batterie" && v == "87 %"));
        assert!(parse_windows_hardware("rien").is_empty());
    }


    #[test]
    fn english_rows_for_battery_bios_and_health() {
        use multitool_core::i18n::{with_lang, Lang};
        let dir = std::env::temp_dir().join(format!("mt-machine-en-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let dmi = dir.join("dmi");
        let bat = dir.join("power").join("BAT0");
        std::fs::create_dir_all(&dmi).unwrap();
        std::fs::create_dir_all(&bat).unwrap();
        for (f, v) in [("sys_vendor", "LENOVO"), ("product_name", "ThinkPad X1"), ("bios_version", "N3J"), ("bios_date", "03/02/2024")] {
            std::fs::write(dmi.join(f), format!("{v}\n")).unwrap();
        }
        for (f, v) in [("type", "Battery"), ("capacity", "80"), ("status", "Discharging"), ("energy_full", "40000"), ("energy_full_design", "50000")] {
            std::fs::write(bat.join(f), format!("{v}\n")).unwrap();
        }
        let rows = with_lang(Lang::En, || linux_dmi_rows(&dmi));
        assert_eq!(rows[0].0, "Model");
        assert!(rows.iter().any(|(k, v)| k == "BIOS / UEFI" && v.contains("dated 03/02/2024")), "{rows:?}");
        let battery = with_lang(Lang::En, || linux_battery_rows(&dir.join("power")));
        assert!(battery.iter().any(|(k, v)| k == "Battery" && v == "80 % (on battery)"), "{battery:?}");
        assert!(battery.iter().any(|(k, v)| k == "Battery (health)" && v.ends_with("of the original capacity")), "{battery:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
