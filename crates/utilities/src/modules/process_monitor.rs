//! « Moniteur de processus » : les programmes qui consomment le plus de processeur ou de mémoire en ce moment, pour comprendre
//! pourquoi la machine ralentit. Lecture seule : l'outil n'arrête aucun programme.

use std::collections::HashMap;
use std::time::Duration;

use multitool_core::i18n::tr;
use multitool_core::tf;
use multitool_core::i18n::LocalDecimal;
use multitool_core::{format_size, Field, Grid, Input, Output, ProgressUpdate, Utility, UtilityError, UtilityInfo};
use serde_json::json;
use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System};

pub fn register(registry: &mut multitool_core::Registry) {
    registry.register(Box::new(ProcessMonitor));
}

pub struct ProcessMonitor;

/// Durée entre les deux relevés qui servent à calculer l'usage du processeur (un seul relevé ne donne que 0 %).
const SAMPLE: Duration = Duration::from_millis(1000);

/// Ce que l'on retient d'un processus.
#[derive(Debug, Clone, PartialEq)]
pub struct Row {
    pub pid: u32,
    pub name: String,
    /// Usage du processeur en pourcentage d'UN cœur (peut dépasser 100 sur plusieurs cœurs).
    pub cpu: f32,
    pub memory: u64,
    pub run_secs: u64,
}

impl Utility for ProcessMonitor {
    fn info(&self) -> UtilityInfo {
        UtilityInfo::new(
            "process_monitor",
            tr("Moniteur de processus", "Process monitor"),
            tr("Liste les programmes qui consomment le plus de processeur ou de mémoire, regroupés par nom, pour comprendre pourquoi la machine ralentit.", "Lists the programs that use the most processor or memory, grouped by name, to understand why the machine slows down."),
            "Système",
        )
        .order(40)
    }

    fn fields(&self) -> Vec<Field> {
        vec![
            Field::select("sort", tr("Classer par", "Sort by"), &[("memory", tr("Mémoire utilisée", "Memory used")), ("cpu", tr("Processeur (sur 1 seconde)", "Processor (over 1 second)"))]).default_value(json!("memory")),
            Field::number("count", tr("Nombre de programmes à afficher", "Number of programs to show")).range(5.0, 200.0).default_value(json!(25)),
            Field::text("filter", tr("Nom contenant", "Name containing")).placeholder(tr("ex. chrome", "e.g. chrome")).optional(),
        ]
    }

    fn run(&self, input: &Input) -> Result<Output, UtilityError> {
        self.run_with_progress(input, &|_| {})
    }

    fn run_with_progress(&self, input: &Input, progress: &dyn Fn(ProgressUpdate)) -> Result<Output, UtilityError> {
        progress(ProgressUpdate::indeterminate(tr("Mesure du processeur pendant 1 seconde…", "Measuring the processor for 1 second…")));
        let mut system = System::new();
        system.refresh_memory();
        system.refresh_cpu_all();
        system.refresh_processes_specifics(ProcessesToUpdate::All, true, ProcessRefreshKind::everything());
        std::thread::sleep(SAMPLE.max(sysinfo::MINIMUM_CPU_UPDATE_INTERVAL));
        system.refresh_cpu_all();
        system.refresh_processes_specifics(ProcessesToUpdate::All, true, ProcessRefreshKind::everything());
        let rows: Vec<Row> = system
            .processes()
            .values()
            // Sous Linux, sysinfo liste aussi les fils d'exécution (threads) comme des processus, avec la mémoire de leur processus :
            // on les écarte, sinon la mémoire serait comptée plusieurs fois.
            .filter(|p| p.thread_kind().is_none())
            .map(|p| Row { pid: p.pid().as_u32(), name: p.name().to_string_lossy().into_owned(), cpu: p.cpu_usage(), memory: p.memory(), run_secs: p.run_time() })
            .collect();
        let cores = system.cpus().len().max(1);
        let count = input.number("count").unwrap_or(25.0).clamp(5.0, 200.0) as usize;
        Ok(report(
            rows,
            &Totals { cpu: system.global_cpu_usage(), cores, memory_used: system.used_memory(), memory_total: system.total_memory() },
            &input.string("sort"),
            input.string("filter").trim(),
            count,
        ))
    }
}

/// Chiffres globaux de la machine.
pub struct Totals {
    pub cpu: f32,
    pub cores: usize,
    pub memory_used: u64,
    pub memory_total: u64,
}

/// Un programme = tous les processus de même nom (un navigateur en lance des dizaines) : usage cumulé.
#[derive(Debug, Clone, PartialEq)]
pub struct Group {
    pub name: String,
    pub processes: usize,
    pub cpu: f32,
    pub memory: u64,
    /// Durée d'exécution du plus ancien processus du groupe.
    pub run_secs: u64,
    pub first_pid: u32,
}

/// Regroupe les processus de même nom (insensible à la casse) : nombre, processeur, mémoire et durée cumulés.
pub fn group_by_name(rows: Vec<Row>) -> Vec<Group> {
    let mut groups: HashMap<String, Group> = HashMap::new();
    for row in rows {
        let key = row.name.to_lowercase();
        let group = groups.entry(key).or_insert_with(|| Group { name: row.name.clone(), processes: 0, cpu: 0.0, memory: 0, run_secs: 0, first_pid: row.pid });
        group.processes += 1;
        group.cpu += row.cpu;
        group.memory += row.memory;
        group.run_secs = group.run_secs.max(row.run_secs);
        group.first_pid = group.first_pid.min(row.pid);
    }
    groups.into_values().collect()
}

/// Présente les programmes les plus gourmands, filtrés par nom et triés par processeur ou mémoire, avec les totaux de la machine.
pub fn report(rows: Vec<Row>, totals: &Totals, sort: &str, filter: &str, count: usize) -> Output {
    let total_processes = rows.len();
    let mut groups = group_by_name(rows);
    if !filter.is_empty() {
        let wanted = filter.to_lowercase();
        groups.retain(|g| g.name.to_lowercase().contains(&wanted));
    }
    if sort == "cpu" {
        groups.sort_by(|a, b| b.cpu.total_cmp(&a.cpu).then(b.memory.cmp(&a.memory)));
    } else {
        groups.sort_by(|a, b| b.memory.cmp(&a.memory).then(b.cpu.total_cmp(&a.cpu)));
    }
    let matched = groups.len();
    groups.truncate(count);
    let mut grid = Grid::new(&[tr("Programme", "Program"), tr("Processus", "Processes"), tr("Processeur", "Processor"), tr("Mémoire", "Memory"), tr("Part de la mémoire", "Share of memory"), tr("Actif depuis", "Running for"), tr("N° (PID)", "No. (PID)")]);
    for g in &groups {
        let share = if totals.memory_total == 0 { 0.0 } else { g.memory as f64 * 100.0 / totals.memory_total as f64 };
        grid.push(vec![
            g.name.clone(),
            g.processes.to_string(),
            // Normalisé sur l'ensemble de la machine (100 % = tous les cœurs à fond), plus parlant que « 340 % ».
            format!("{:.1} %", f64::from(g.cpu) / totals.cores as f64).local_decimal(),
            format_size(g.memory),
            format!("{share:.1} %").local_decimal(),
            duration(g.run_secs),
            if g.processes == 1 { g.first_pid.to_string() } else { tf!("{} et autres", "{} and others", g.first_pid) },
        ]);
    }
    let memory_percent = if totals.memory_total == 0 { 0.0 } else { totals.memory_used as f64 * 100.0 / totals.memory_total as f64 };
    let mut rows = vec![
        (tr("Processeur (toute la machine)", "Processor (whole machine)").to_string(), tf!("{:.0} % sur {} cœurs", "{:.0} % over {} cores", totals.cpu, totals.cores)),
        (tr("Mémoire", "Memory").into(), tf!("{} utilisés sur {} ({memory_percent:.0} %)", "{} used out of {} ({memory_percent:.0} %)", format_size(totals.memory_used), format_size(totals.memory_total))),
        (tr("Processus en cours", "Running processes").into(), total_processes.to_string()),
    ];
    if !filter.is_empty() {
        rows.push((tr("Programmes correspondant au filtre", "Programs matching the filter").into(), matched.to_string()));
    }
    let hint = if groups.is_empty() {
        tr("Aucun programme ne correspond à ce nom.", "No program matches this name.").to_string()
    } else {
        tf!(
            "Les processus de même nom sont regroupés. Le processeur est mesuré sur 1 seconde et rapporté à toute la machine (100 % = tous les cœurs saturés). Lecture seule : pour arrêter un programme, utilisez le gestionnaire des tâches du système. {matched} programme(s) distinct(s) au total.", "Processes with the same name are grouped. The processor is measured over 1 second and scaled to the whole machine (100 % = all cores saturated). Read-only: to stop a program, use the system's task manager. {matched} distinct program(s) in total."
        )
    };
    let output = Output::table(rows);
    if groups.is_empty() {
        output.with_text(hint)
    } else {
        output.with_grid(grid).with_text(hint)
    }
}

/// « 3 j 4 h », « 2 h 05 min », « 7 min » : durée lisible.
pub fn duration(secs: u64) -> String {
    let (days, hours, minutes) = (secs / 86_400, secs % 86_400 / 3_600, secs % 3_600 / 60);
    if days > 0 {
        tf!("{days} j {hours} h", "{days} d {hours} h")
    } else if hours > 0 {
        format!("{hours} h {minutes:02} min")
    } else if minutes > 0 {
        format!("{minutes} min")
    } else {
        format!("{secs} s")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(pid: u32, name: &str, cpu: f32, memory: u64, run_secs: u64) -> Row {
        Row { pid, name: name.into(), cpu, memory, run_secs }
    }

    fn totals() -> Totals {
        Totals { cpu: 40.0, cores: 4, memory_used: 8 << 30, memory_total: 16 << 30 }
    }

    #[test]
    fn processes_with_the_same_name_are_added_up() {
        let groups = group_by_name(vec![row(10, "Chrome", 30.0, 1 << 30, 100), row(7, "chrome", 20.0, 2 << 30, 500), row(3, "sshd", 0.0, 1 << 20, 9)]);
        assert_eq!(groups.len(), 2);
        let chrome = groups.iter().find(|g| g.name.to_lowercase() == "chrome").unwrap();
        assert_eq!((chrome.processes, chrome.memory, chrome.run_secs, chrome.first_pid), (2, 3 << 30, 500, 7));
        assert!((chrome.cpu - 50.0).abs() < 1e-3);
    }

    #[test]
    fn sorting_filtering_and_limits_apply() {
        let rows = vec![row(1, "a", 90.0, 1 << 20, 5), row(2, "b", 10.0, 3 << 30, 5), row(3, "c", 50.0, 1 << 30, 5)];
        let by_memory = report(rows.clone(), &totals(), "memory", "", 2);
        let grid = by_memory.grid.unwrap();
        assert_eq!(grid.rows.len(), 2);
        assert_eq!(grid.rows[0][0], "b");
        let by_cpu = report(rows.clone(), &totals(), "cpu", "", 3).grid.unwrap();
        assert_eq!(by_cpu.rows[0][0], "a");
        assert_eq!(by_cpu.rows[0][2], "22,5 %"); // 90 % d'un cœur sur 4 cœurs
        let filtered = report(rows.clone(), &totals(), "memory", "C", 10);
        assert_eq!(filtered.grid.unwrap().rows.len(), 1);
        assert!(filtered.table.iter().any(|e| e.label.starts_with("Programmes correspondant") && e.value == "1"));
        let none = report(rows, &totals(), "memory", "zzz", 10);
        assert!(none.grid.is_none() && none.text.contains("Aucun"));
    }

    #[test]
    fn totals_and_durations_are_readable() {
        let output = report(vec![row(1, "a", 1.0, 1, 1)], &totals(), "memory", "", 5);
        assert_eq!(output.table[0].value, "40 % sur 4 cœurs");
        assert!(output.table[1].value.ends_with("(50 %)"), "{}", output.table[1].value);
        assert_eq!(duration(42), "42 s");
        assert_eq!(duration(7 * 60), "7 min");
        assert_eq!(duration(2 * 3600 + 5 * 60), "2 h 05 min");
        assert_eq!(duration(3 * 86_400 + 4 * 3600), "3 j 4 h");
    }

    #[test]
    fn the_real_machine_has_at_least_this_process() {
        let output = ProcessMonitor.run(&Input::new().with("sort", "memory").with("count", 10)).unwrap();
        let processes: usize = output.table.iter().find(|e| e.label == "Processus en cours").unwrap().value.parse().unwrap();
        assert!(processes >= 1);
        let grid = output.grid.unwrap();
        assert!(grid.rows.len() <= 10 && !grid.rows.is_empty());
        assert_eq!(grid.rows[0].len(), grid.columns.len());
    }

    #[test]
    fn the_english_report_has_english_labels_and_units() {
        use multitool_core::i18n::{with_lang, Lang};
        let output = with_lang(Lang::En, || report(vec![row(1, "a", 90.0, 1 << 20, 3 * 86_400 + 4 * 3600)], &totals(), "cpu", "", 5));
        assert_eq!(output.table[0].label, "Processor (whole machine)");
        assert_eq!(output.table[0].value, "40 % over 4 cores");
        let grid = output.grid.unwrap();
        assert_eq!(grid.columns[0], "Program");
        assert_eq!(grid.rows[0][2], "22.5 %");
        assert_eq!(grid.rows[0][5], "3 d 4 h");
        let none = with_lang(Lang::En, || report(vec![row(1, "a", 1.0, 1, 1)], &totals(), "memory", "zzz", 10));
        assert!(none.text.starts_with("No program matches"), "{}", none.text);
    }
}
