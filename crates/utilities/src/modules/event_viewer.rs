//! « Visionneuse de journaux d'événements » : relit les journaux du système (Windows : Observateur d'événements, via
//! PowerShell ; Linux : journal systemd, via `journalctl`) et ne montre que l'utile : erreurs et avertissements des
//! dernières heures, regroupés quand un même message se répète, avec les sources les plus bavardes. Lecture seule.
//!
//! macOS n'est pas pris en charge (l'outil n'y est pas proposé). Les heures sont affichées en UTC.

use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

use multitool_core::i18n::tr;
use multitool_core::tf;
use multitool_core::{hidden_command, Field, Grid, Input, Output, ProgressUpdate, Registry, Utility, UtilityError, UtilityInfo};
use serde_json::{json, Value};

pub fn register(registry: &mut Registry) {
    if !cfg!(target_os = "macos") {
        registry.register(Box::new(EventViewer));
    }
}

/// Nombre maximal d'événements lus puis de lignes affichées.
const MAX_READ: usize = 5000;
const MAX_SHOWN: usize = 1000;

pub struct EventViewer;

impl Utility for EventViewer {
    fn info(&self) -> UtilityInfo {
        UtilityInfo::new(
            "event_viewer",
            tr("Journaux d'événements", "Event logs"),
            tr("Relit les journaux du système (Observateur d'événements sous Windows, journal systemd sous Linux) : erreurs et avertissements récents, regroupés, avec les sources les plus bavardes.", "Rereads the system logs (Event Viewer on Windows, systemd journal on Linux): recent errors and warnings, grouped, with the noisiest sources."),
            "Système",
        ).watchable()
        .order(50)
    }

    fn fields(&self) -> Vec<Field> {
        let logs: &[(&str, &str)] = if cfg!(windows) {
            &[("system", tr("Système", "System")), ("application", "Application"), ("security", tr("Sécurité (droits administrateur)", "Security (administrator rights)"))]
        } else {
            &[("system", tr("Tout le journal", "Whole log")), ("kernel", tr("Noyau (matériel, pilotes)", "Kernel (hardware, drivers)")), ("auth", tr("Connexions et authentification", "Logins and authentication"))]
        };
        vec![
            Field::select("log", tr("Journal", "Log"), logs).default_value(json!("system")),
            Field::select(
                "level",
                tr("Gravité minimale", "Minimum severity"),
                &[("errors", tr("Erreurs et critiques", "Errors and critical")), ("warnings", tr("Avertissements et plus graves", "Warnings and more serious")), ("all", tr("Tout, même les informations", "Everything, even information"))],
            )
            .default_value(json!("warnings")),
            Field::number("hours", tr("Période (heures en arrière)", "Period (hours back)")).default_value(json!(24)).range(1.0, 720.0),
            Field::text("contains", tr("Contient (source ou message)", "Contains (source or message)")).placeholder(tr("ex. disk, nvidia, échec", "e.g. disk, nvidia, failure")).optional(),
            Field::checkbox("group", tr("Regrouper les messages identiques", "Group identical messages")).default_value(json!(true)),
        ]
    }

    fn run(&self, input: &Input) -> Result<Output, UtilityError> {
        self.run_with_progress(input, &|_| {})
    }

    fn run_with_progress(&self, input: &Input, progress: &dyn Fn(ProgressUpdate)) -> Result<Output, UtilityError> {
        let log = input.string("log");
        let level = Filter::from_id(&input.string("level")).ok_or_else(|| UtilityError::InvalidInput(tr("Gravité inconnue.", "Unknown severity.").into()))?;
        let hours = input.number("hours").unwrap_or(24.0);
        if !(1.0..=720.0).contains(&hours) {
            return Err(UtilityError::InvalidInput(tr("La période va de 1 à 720 heures (30 jours).", "The period goes from 1 to 720 hours (30 days).").into()));
        }
        let hours = hours as u32;
        progress(ProgressUpdate::indeterminate(tr("Lecture du journal…", "Reading the log…")));
        let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64);
        let mut events = read_events(&log, level, hours)?;
        let read = events.len();
        events.retain(|e| e.time >= now - i64::from(hours) * 3600 && level.keeps(e.level));
        let contains = input.string("contains").trim().to_lowercase();
        if !contains.is_empty() {
            events.retain(|e| e.source.to_lowercase().contains(&contains) || e.message.to_lowercase().contains(&contains));
        }
        events.sort_by_key(|e| std::cmp::Reverse(e.time));
        Ok(render(&events, input.bool("group"), hours, read))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Level {
    Critical,
    Error,
    Warning,
    Info,
}

impl Level {
    /// Libellé français du niveau (Critique, Erreur, Avertissement, Information).
    fn label(self) -> &'static str {
        match self {
            Self::Critical => tr("Critique", "Critical"),
            Self::Error => tr("Erreur", "Error"),
            Self::Warning => tr("Avertissement", "Warning"),
            Self::Info => tr("Information", "Information"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Filter {
    Errors,
    Warnings,
    All,
}

impl Filter {
    /// Filtre de niveau désigné par un identifiant de la liste déroulante (erreurs, avertissements, tout).
    fn from_id(id: &str) -> Option<Self> {
        Some(match id {
            "errors" => Self::Errors,
            "warnings" => Self::Warnings,
            "all" => Self::All,
            _ => return None,
        })
    }

    /// Vrai si un événement de ce niveau passe le filtre.
    fn keeps(self, level: Level) -> bool {
        match self {
            Self::Errors => level <= Level::Error,
            Self::Warnings => level <= Level::Warning,
            Self::All => true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    /// Secondes depuis 1970 (UTC).
    pub time: i64,
    pub level: Level,
    pub source: String,
    /// Identifiant d'événement (Windows) ou service (Linux) ; vide si inconnu.
    pub id: String,
    pub message: String,
}

/// Lit les événements : fichier d'exemple au format `journalctl -o json` si `MULTITOOL_EVENTS_JOURNAL` est défini (essais),
/// sinon PowerShell sous Windows, `journalctl` ailleurs.
fn read_events(log: &str, level: Filter, hours: u32) -> Result<Vec<Event>, UtilityError> {
    if let Some(path) = std::env::var_os("MULTITOOL_EVENTS_JOURNAL").filter(|p| !p.is_empty()) {
        let text = std::fs::read_to_string(&path).map_err(|e| UtilityError::Failed(tf!("Fichier d'essai illisible : {e}", "Test file unreadable: {e}")))?;
        return Ok(parse_journal(&text));
    }
    if cfg!(windows) {
        let output = hidden_command("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", &powershell_script(log, level, hours)])
            .output()
            .map_err(|e| UtilityError::Failed(tf!("PowerShell est introuvable : {e}", "PowerShell cannot be found: {e}")))?;
        let text = String::from_utf8_lossy(&output.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&output.stderr).to_lowercase();
        if stderr.contains("unauthorized") || stderr.contains("accès") || stderr.contains("access") {
            return Err(UtilityError::Failed(tr("Accès refusé à ce journal : lancez Multitool en tant qu'administrateur (nécessaire pour le journal Sécurité).", "Access to this log denied: start Multitool as administrator (needed for the Security log).").into()));
        }
        parse_powershell(&text).map_err(UtilityError::Failed)
    } else {
        let mut args: Vec<String> = vec!["-o".into(), "json".into(), "--no-pager".into(), "-r".into(), "-n".into(), MAX_READ.to_string(), format!("--since=-{hours}h")];
        match level {
            Filter::Errors => args.extend(["-p".into(), "err".into()]),
            Filter::Warnings => args.extend(["-p".into(), "warning".into()]),
            Filter::All => {}
        }
        match log {
            "kernel" => args.push("-k".into()),
            "auth" => args.extend(["SYSLOG_FACILITY=4".into(), "+".into(), "SYSLOG_FACILITY=10".into()]),
            _ => {}
        }
        let output = hidden_command("journalctl")
            .args(&args)
            .output()
            .map_err(|_| UtilityError::Failed(tr("journalctl est introuvable : ce système n'utilise pas systemd, ou il n'est pas installé.", "journalctl cannot be found: this system does not use systemd, or it is not installed.").into()))?;
        let text = String::from_utf8_lossy(&output.stdout).into_owned();
        if !output.status.success() && text.trim().is_empty() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(UtilityError::Failed(tf!(
                "journalctl a échoué : {}. Pour lire tous les journaux, il faut être dans le groupe « systemd-journal » (ou « adm »), ou utiliser sudo.", "journalctl failed: {}. To read all the logs, you must be in the “systemd-journal” (or “adm”) group, or use sudo.",
                stderr.trim()
            )));
        }
        Ok(parse_journal(&text))
    }
}

/// Commande PowerShell (sortie UTF-8, JSON compact). Les noms de journal sont fixes : aucune saisie n'y entre.
fn powershell_script(log: &str, level: Filter, hours: u32) -> String {
    let name = match log {
        "application" => "Application",
        "security" => "Security",
        _ => "System",
    };
    let levels = match level {
        Filter::Errors => "; Level=1,2",
        Filter::Warnings => "; Level=1,2,3",
        Filter::All => "",
    };
    format!(
        "[Console]::OutputEncoding=[Text.Encoding]::UTF8; $ErrorActionPreference='SilentlyContinue'; \
         $e = Get-WinEvent -FilterHashtable @{{LogName='{name}'; StartTime=(Get-Date).AddHours(-{hours}){levels}}} -MaxEvents {MAX_READ}; \
         if ($e) {{ @($e | ForEach-Object {{ [pscustomobject]@{{ t=$_.TimeCreated.ToUniversalTime().ToString('o'); l=[int]$_.Level; p=$_.ProviderName; i=$_.Id; m=$_.Message }} }}) | ConvertTo-Json -Compress }}"
    )
}

/// Lignes JSON de `journalctl -o json` (une par événement). Les lignes illisibles sont ignorées.
pub fn parse_journal(text: &str) -> Vec<Event> {
    text.lines()
        .filter_map(|line| {
            let value: Value = serde_json::from_str(line.trim()).ok()?;
            let micros: i64 = value.get("__REALTIME_TIMESTAMP")?.as_str()?.parse().ok()?;
            let priority: u8 = value.get("PRIORITY").and_then(Value::as_str).and_then(|p| p.parse().ok()).unwrap_or(6);
            let level = match priority {
                0..=2 => Level::Critical,
                3 => Level::Error,
                4 => Level::Warning,
                _ => Level::Info,
            };
            let text_of = |key: &str| match value.get(key) {
                Some(Value::String(s)) => s.clone(),
                // Message binaire : tableau d'octets.
                Some(Value::Array(bytes)) => String::from_utf8_lossy(&bytes.iter().filter_map(|b| b.as_u64().map(|b| b as u8)).collect::<Vec<u8>>()).into_owned(),
                _ => String::new(),
            };
            let source = [text_of("SYSLOG_IDENTIFIER"), text_of("_COMM")].into_iter().find(|s| !s.is_empty()).unwrap_or_default();
            Some(Event { time: micros / 1_000_000, level, source, id: unit_name(&text_of("_SYSTEMD_UNIT")), message: text_of("MESSAGE") })
        })
        .collect()
}

/// « ssh.service » → « ssh » : le type d'unité n'apporte rien ici (et « nom.service » serait pris pour un nom de domaine par l'interface).
fn unit_name(unit: &str) -> String {
    const TYPES: [&str; 8] = [".service", ".socket", ".timer", ".mount", ".scope", ".slice", ".target", ".path"];
    TYPES.iter().find_map(|t| unit.strip_suffix(t)).unwrap_or(unit).to_string()
}

/// Sortie JSON de PowerShell : un tableau d'objets `{t, l, p, i, m}` (ou rien s'il n'y a aucun événement).
pub fn parse_powershell(text: &str) -> Result<Vec<Event>, String> {
    let text = text.trim().trim_start_matches('\u{feff}');
    if text.is_empty() {
        return Ok(Vec::new());
    }
    let value: Value = serde_json::from_str(text).map_err(|e| tf!("Réponse de PowerShell illisible : {e}", "Unreadable PowerShell answer: {e}"))?;
    let items = match value {
        Value::Array(items) => items,
        single @ Value::Object(_) => vec![single],
        _ => return Err(tr("Réponse de PowerShell inattendue.", "Unexpected PowerShell answer.").into()),
    };
    Ok(items
        .iter()
        .filter_map(|item| {
            let time = parse_iso(item.get("t")?.as_str()?)?;
            let level = match item.get("l").and_then(Value::as_i64).unwrap_or(4) {
                1 => Level::Critical,
                2 => Level::Error,
                3 => Level::Warning,
                _ => Level::Info,
            };
            let string = |key: &str| match item.get(key) {
                Some(Value::String(s)) => s.clone(),
                Some(Value::Number(n)) => n.to_string(),
                _ => String::new(),
            };
            Some(Event { time, level, source: string("p"), id: string("i"), message: string("m") })
        })
        .collect())
}

/// « 2026-12-24T18:00:00.1234567Z » → secondes depuis 1970 (UTC) ; les fractions et le fuseau « Z » sont ignorés.
pub fn parse_iso(text: &str) -> Option<i64> {
    let (date, time) = text.split_once('T')?;
    let mut d = date.split('-').map(|p| p.parse::<i64>().ok());
    let (year, month, day) = (d.next()??, d.next()??, d.next()??);
    let clock = time.split(['.', 'Z', '+']).next()?;
    let mut t = clock.split(':').map(|p| p.parse::<i64>().ok());
    let (h, m, s) = (t.next()??, t.next()??, t.next()??);
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || h > 23 || m > 59 || s > 60 {
        return None;
    }
    Some(days_from_civil(year, month, day) * 86_400 + h * 3600 + m * 60 + s)
}

/// Jours depuis le 01/01/1970 (calendrier grégorien, algorithme de H. Hinnant).
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = year - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Secondes depuis 1970 → « 2026-12-24 18:00:00 » (UTC).
pub fn format_utc(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let rest = secs.rem_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02}", rest / 3600, rest % 3600 / 60, rest % 60)
}

/// Une seule ligne, coupée à 300 caractères.
fn one_line(message: &str) -> String {
    let flat = message.split_whitespace().collect::<Vec<_>>().join(" ");
    if flat.chars().count() > 300 {
        format!("{}…", flat.chars().take(300).collect::<String>())
    } else {
        flat
    }
}

/// Présente les événements : tableau (regroupé par événement identique si demandé) et synthèse par niveau et par source.
fn render(events: &[Event], group: bool, hours: u32, read: usize) -> Output {
    let count = |level: Level| events.iter().filter(|e| e.level == level).count();
    let mut by_source: HashMap<&str, usize> = HashMap::new();
    for event in events {
        *by_source.entry(if event.source.is_empty() { tr("(sans nom)", "(no name)") } else { &event.source }).or_default() += 1;
    }
    let mut sources: Vec<(&str, usize)> = by_source.into_iter().collect();
    sources.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
    let mut table = vec![
        (tr("Période", "Period").to_string(), tf!("{hours} dernière(s) heure(s)", "last {hours} hour(s)")),
        (tr("Événements", "Events").to_string(), events.len().to_string()),
        (tr("Critiques", "Critical").to_string(), count(Level::Critical).to_string()),
        (tr("Erreurs", "Errors").to_string(), count(Level::Error).to_string()),
        (tr("Avertissements", "Warnings").to_string(), count(Level::Warning).to_string()),
    ];
    if let Some((name, n)) = sources.first() {
        table.push((tr("Source la plus bavarde", "Noisiest source").to_string(), format!("{name} ({n})")));
    }
    let mut output = Output::table(table);
    if events.is_empty() {
        let mut text = String::from(tr("Aucun événement à ce niveau sur la période : rien d'anormal signalé.", "No event at this level over the period: nothing unusual reported."));
        if read >= MAX_READ {
            text.push_str(tr(" (Le journal est très volumineux : seuls les plus récents ont été lus.)", " (The log is very large: only the most recent events were read.)"));
        }
        return output.with_text(text);
    }
    let mut grid;
    let shown;
    if group {
        grid = Grid::new(&[tr("Dernière occurrence (UTC)", "Last occurrence (UTC)"), tr("Niveau", "Level"), tr("Occurrences", "Occurrences"), tr("Source", "Source"), tr("Message", "Message"), "Id"]);
        let mut groups: Vec<(&Event, usize)> = Vec::new();
        let mut index: HashMap<(Level, &str, &str, &str), usize> = HashMap::new();
        for event in events {
            let key = (event.level, event.source.as_str(), event.id.as_str(), event.message.as_str());
            match index.get(&key) {
                Some(&at) => groups[at].1 += 1,
                None => {
                    index.insert(key, groups.len());
                    groups.push((event, 1));
                }
            }
        }
        groups.sort_by_key(|(e, n)| (std::cmp::Reverse(*n), e.level, std::cmp::Reverse(e.time)));
        shown = groups.len();
        for (event, n) in groups.iter().take(MAX_SHOWN) {
            grid.push(vec![format_utc(event.time), event.level.label().into(), n.to_string(), event.source.clone(), one_line(&event.message), event.id.clone()]);
        }
    } else {
        grid = Grid::new(&[tr("Heure (UTC)", "Time (UTC)"), tr("Niveau", "Level"), tr("Source", "Source"), tr("Message", "Message"), "Id"]);
        shown = events.len();
        for event in events.iter().take(MAX_SHOWN) {
            grid.push(vec![format_utc(event.time), event.level.label().into(), event.source.clone(), one_line(&event.message), event.id.clone()]);
        }
    }
    let top: Vec<String> = sources.iter().take(5).map(|(name, n)| format!("{name} ({n})")).collect();
    let mut text = tf!("Sources les plus fréquentes : {}.", "Most frequent sources: {}.", top.join(", "));
    if shown > MAX_SHOWN {
        text.push_str(&tf!("\nAffichage limité aux {MAX_SHOWN} premières lignes sur {shown}.", "\nDisplay limited to the first {MAX_SHOWN} lines out of {shown}."));
    }
    if read >= MAX_READ {
        text.push_str(&tf!("\nLe journal est très volumineux : seuls les {MAX_READ} événements les plus récents ont été lus ; réduisez la période ou relevez la gravité.", "\nThe log is very large: only the {MAX_READ} most recent events were read; shorten the period or raise the severity."));
    }
    text.push_str(tr("\nUne erreur isolée n'est pas forcément grave : regardez surtout celles qui se répètent. Les heures sont en UTC.", "\nAn isolated error is not necessarily serious: look mostly at those that repeat. Times are in UTC."));
    output = output.with_grid(grid);
    output.with_text(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_766_599_200; // 2025-12-24 18:00:00 UTC

    fn journal_line(offset: i64, priority: &str, ident: &str, unit: &str, message: &str) -> String {
        json!({"__REALTIME_TIMESTAMP": ((NOW + offset) * 1_000_000 + 123).to_string(), "PRIORITY": priority, "SYSLOG_IDENTIFIER": ident, "_SYSTEMD_UNIT": unit, "MESSAGE": message}).to_string()
    }

    #[test]
    fn dates_convert_both_ways() {
        assert_eq!(format_utc(0), "1970-01-01 00:00:00");
        assert_eq!(format_utc(1_700_000_000), "2023-11-14 22:13:20");
        assert_eq!(format_utc(NOW), "2025-12-24 18:00:00");
        assert_eq!(format_utc(951_782_400), "2000-02-29 00:00:00", "année bissextile");
        assert_eq!(format_utc(-86_400), "1969-12-31 00:00:00");
        for secs in [0, 1_700_000_000, NOW, 951_782_400 + 86_399] {
            assert_eq!(parse_iso(&format_utc(secs).replace(' ', "T")), Some(secs));
        }
        assert_eq!(parse_iso("2025-12-24T18:00:00.1234567Z"), Some(NOW));
        for bad in ["", "2025-12-24", "2025-13-01T00:00:00Z", "2025-12-24T25:00:00Z", "n'importe quoi"] {
            assert_eq!(parse_iso(bad), None, "{bad}");
        }
    }

    #[test]
    fn journal_lines_are_parsed_with_priorities_and_binary_messages() {
        let text = [
            journal_line(-10, "3", "kernel", "", "I/O error, dev sda"),
            journal_line(-20, "4", "sshd", "ssh.service", "Failed password for root"),
            journal_line(-30, "6", "cron", "cron.service", "job done"),
            journal_line(-40, "1", "systemd", "", "Emergency"),
            "pas du json".to_string(),
            json!({"__REALTIME_TIMESTAMP": "1766599200000000", "_COMM": "binaire", "MESSAGE": [104, 105, 255]}).to_string(),
        ]
        .join("\n");
        let events = parse_journal(&text);
        assert_eq!(events.len(), 5);
        assert_eq!((events[0].level, events[0].source.as_str(), events[0].time), (Level::Error, "kernel", NOW - 10));
        assert_eq!((events[1].level, events[1].id.as_str()), (Level::Warning, "ssh"));
        assert_eq!(events[2].level, Level::Info);
        assert_eq!(events[3].level, Level::Critical);
        assert_eq!((events[4].source.as_str(), events[4].message.as_str(), events[4].level), ("binaire", "hi\u{fffd}", Level::Info), "sans priorité : information");
    }

    #[test]
    fn powershell_output_handles_arrays_single_objects_and_empty() {
        let one = r#"{"t":"2025-12-24T18:00:00.5Z","l":2,"p":"Disk","i":153,"m":"Erreur de lecture\r\nsur le disque"}"#;
        let many = format!("\u{feff}[{one},{{\"t\":\"2025-12-24T17:00:00Z\",\"l\":3,\"p\":null,\"i\":1,\"m\":null}},{{\"t\":\"invalide\",\"l\":2}}]");
        let events = parse_powershell(&many).unwrap();
        assert_eq!(events.len(), 2, "l'événement à l'heure illisible est écarté");
        assert_eq!((events[0].time, events[0].level, events[0].id.as_str()), (NOW, Level::Error, "153"));
        assert_eq!(events[1].source, "");
        assert_eq!(parse_powershell(one).unwrap().len(), 1, "un seul événement : objet, pas tableau");
        assert!(parse_powershell("").unwrap().is_empty());
        assert!(parse_powershell("  \n").unwrap().is_empty());
        assert!(parse_powershell("Get-WinEvent : erreur").is_err());
        assert!(parse_powershell("42").is_err());
    }

    #[test]
    fn the_script_uses_only_known_log_names_and_levels() {
        let script = powershell_script("security'; Remove-Item *; '", Filter::Errors, 12);
        assert!(script.contains("LogName='System'"), "un nom inconnu retombe sur Système : aucune injection possible");
        assert!(!script.contains("Remove-Item"));
        assert!(script.contains("AddHours(-12); Level=1,2"));
        assert!(powershell_script("application", Filter::All, 1).contains("LogName='Application'") && !powershell_script("application", Filter::All, 1).contains("Level="));
        assert!(powershell_script("security", Filter::Warnings, 1).contains("Level=1,2,3"));
    }

    fn sample_events() -> Vec<Event> {
        let mut events = parse_journal(
            &[
                journal_line(-10, "3", "kernel", "", "I/O error, dev sda"),
                journal_line(-60, "3", "kernel", "", "I/O error, dev sda"),
                journal_line(-90, "3", "kernel", "", "I/O error, dev sda"),
                journal_line(-20, "4", "sshd", "ssh.service", "Failed password for root"),
                journal_line(-30, "2", "systemd", "", "Panic"),
            ]
            .join("\n"),
        );
        events.sort_by_key(|e| std::cmp::Reverse(e.time));
        events
    }

    #[test]
    fn grouping_counts_repeats_and_sorts_by_frequency() {
        let output = render(&sample_events(), true, 24, 5);
        let value = |label: &str| output.table.iter().find(|e| e.label == label).unwrap().value.clone();
        assert_eq!((value("Événements").as_str(), value("Critiques").as_str(), value("Erreurs").as_str(), value("Avertissements").as_str()), ("5", "1", "3", "1"));
        assert_eq!(value("Source la plus bavarde"), "kernel (3)");
        let grid = output.grid.unwrap();
        assert_eq!(grid.rows.len(), 3);
        assert_eq!((grid.rows[0][2].as_str(), grid.rows[0][3].as_str(), grid.rows[0][5].as_str()), ("3", "kernel", ""));
        assert_eq!(grid.rows[0][0], format_utc(NOW - 10), "la dernière occurrence est affichée");
        assert!(output.text.contains("Sources les plus fréquentes : kernel (3)"));
    }

    #[test]
    fn ungrouped_view_is_chronological_and_empty_results_say_so() {
        let output = render(&sample_events(), false, 24, 5);
        let grid = output.grid.unwrap();
        assert_eq!(grid.rows.len(), 5);
        assert_eq!(grid.rows[0][0], format_utc(NOW - 10));
        assert_eq!(grid.rows[4][0], format_utc(NOW - 90));
        let empty = render(&[], true, 6, 0);
        assert!(empty.grid.is_none() && empty.text.contains("rien d'anormal"));
        assert!(render(&[], true, 6, MAX_READ).text.contains("très volumineux"));
    }

    #[test]
    fn long_multiline_messages_become_one_short_line() {
        assert_eq!(one_line("a\n  b\t c"), "a b c");
        let long = one_line(&"é".repeat(500));
        assert_eq!(long.chars().count(), 301);
        assert!(long.ends_with('…'));
    }

    #[test]
    fn the_tool_filters_by_level_period_and_text_from_a_journal_file() {
        // Heures relatives à maintenant : le filtre de période compare à l'horloge réelle.
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64;
        let line = |ago: i64, p: &str, ident: &str, msg: &str| json!({"__REALTIME_TIMESTAMP": ((now - ago) * 1_000_000).to_string(), "PRIORITY": p, "SYSLOG_IDENTIFIER": ident, "MESSAGE": msg}).to_string();
        let file = std::env::temp_dir().join(format!("mt-events-{}.jsonl", std::process::id()));
        std::fs::write(
            &file,
            [line(60, "3", "kernel", "erreur disque"), line(120, "4", "sshd", "tentative échouée"), line(180, "6", "cron", "ok"), line(3 * 3600, "3", "vieux", "il y a 3 h")].join("\n"),
        )
        .unwrap();
        std::env::set_var("MULTITOOL_EVENTS_JOURNAL", &file);
        let run = |level: &str, hours: u32, contains: &str, group: bool| {
            EventViewer.run(&Input::new().with("level", level).with("hours", hours).with("contains", contains).with("group", group)).unwrap()
        };
        let events = |o: &Output| o.table.iter().find(|e| e.label == "Événements").unwrap().value.clone();
        assert_eq!(events(&run("errors", 24, "", true)), "2");
        assert_eq!(events(&run("warnings", 24, "", true)), "3");
        assert_eq!(events(&run("all", 24, "", true)), "4");
        assert_eq!(events(&run("all", 1, "", true)), "3", "la période exclut l'événement de 3 h");
        assert_eq!(events(&run("all", 24, "SSHD", false)), "1");
        assert_eq!(events(&run("all", 24, "disque", false)), "1");
        assert!(EventViewer.run(&Input::new().with("level", "tout").with("hours", 1)).is_err());
        assert!(EventViewer.run(&Input::new().with("level", "all").with("hours", 0)).is_err());
        assert!(EventViewer.run(&Input::new().with("level", "all").with("hours", 721)).is_err());
        std::env::remove_var("MULTITOOL_EVENTS_JOURNAL");
        let _ = std::fs::remove_file(&file);
    }

    #[test]
    fn the_english_report_has_english_labels() {
        use multitool_core::i18n::{with_lang, Lang};
        let events = parse_journal(&[journal_line(-10, "3", "kernel", "", "I/O error, dev sda"), journal_line(-20, "4", "sshd", "ssh.service", "Failed password")].join("\n"));
        let output = with_lang(Lang::En, || render(&events, true, 24, events.len()));
        assert_eq!(output.table[0].label, "Period");
        assert_eq!(output.table[0].value, "last 24 hour(s)");
        let grid = output.grid.expect("grid");
        assert_eq!(grid.columns[1], "Level");
        assert!(grid.rows.iter().any(|row| row[1] == "Error") && grid.rows.iter().any(|row| row[1] == "Warning"), "{:?}", grid.rows);
    }
}
