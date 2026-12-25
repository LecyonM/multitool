//! Impact des programmes de démarrage sur le temps de démarrage.
//!
//! Windows mesure lui-même, à chaque démarrage, ce qui le ralentit : le journal
//! `Microsoft-Windows-Diagnostics-Performance/Operational` reçoit l'événement **100** (durée du démarrage, `BootTime` en
//! millisecondes) et un événement **101** par programme qui l'a ralenti (`Name`, `FriendlyName`, `TotalTime`,
//! `DegradationTime`). C'est la source de la colonne « Impact au démarrage » du Gestionnaire des tâches. Ce fichier ne
//! contient que l'analyse du résultat (JSON produit par PowerShell) et le rapprochement avec les entrées de démarrage,
//! sans accès au système, pour tout essayer sur des données factices ; l'appel de PowerShell est dans `windows.rs`.
//!
//! Sous Linux, seul le temps total du dernier démarrage (`systemd-analyze`) est repris : systemd ne mesure pas les
//! programmes lancés par la session.

// Le journal de Windows n'est lu que sous Windows (et dans les essais de bout en bout) : ailleurs, seuls les tests l'appellent.
#![cfg_attr(not(any(windows, feature = "uninstaller-fixture")), allow(dead_code))]

use std::collections::BTreeMap;

use multitool_core::i18n::tr;
use multitool_core::tf;
use multitool_core::i18n::LocalDecimal;
use serde_json::Value;

use super::Entry;
use crate::modules::encoding_toolbox::days_from_civil;

/// Programme que Windows a signalé comme ayant ralenti un démarrage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlowApp {
    /// Nom du fichier, en minuscules (`onedrive.exe`).
    pub exe: String,
    /// Nom affiché (`Microsoft OneDrive`), éventuellement vide.
    pub friendly: String,
    /// Retard causé au démarrage, en millisecondes.
    pub degradation_ms: u64,
    /// Date du relevé (secondes depuis 1970).
    pub at: i64,
}

/// Ce que l'on sait du démarrage de la machine. `Default` : rien de mesuré.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BootInfo {
    /// Vrai si le système a fourni une mesure (même sans programme fautif) : la colonne « Impact » n'a de sens qu'alors.
    pub measured: bool,
    /// Durée du dernier démarrage, en millisecondes.
    pub last_boot_ms: Option<u64>,
    /// Un programme par nom de fichier, avec son relevé le plus récent, du plus lent au moins lent.
    pub slow: Vec<SlowApp>,
    /// Phrase à afficher quand le système donne un temps de démarrage global sans détail (Linux).
    pub summary: Option<String>,
    /// Pourquoi rien n'a été mesuré (droits, journal vide…), à montrer à l'utilisateur.
    pub note: String,
}

/// Analyse le JSON de PowerShell : un tableau (ou un objet seul, quand il n'y a qu'un événement) de
/// `{ "Id": 100|101, "Time": "2026-12-20T08:01:02.123Z", "Data": { "Name": …, … } }`. Les valeurs de `Data` peuvent
/// être des textes ou des nombres. Un événement mal formé est ignoré ; un JSON illisible est une erreur.
pub fn parse_boot_events(json: &str) -> Result<BootInfo, String> {
    let value: Value = serde_json::from_str(json.trim()).map_err(|e| tf!("réponse illisible : {e}", "unreadable answer: {e}"))?;
    let events: Vec<&Value> = match &value {
        Value::Array(list) => list.iter().collect(),
        Value::Object(_) => vec![&value],
        _ => Vec::new(),
    };
    let mut info = BootInfo::default();
    let mut latest_boot: i64 = i64::MIN;
    let mut apps: BTreeMap<String, SlowApp> = BTreeMap::new();
    for event in events {
        let id = event.get("Id").and_then(Value::as_i64).unwrap_or(0);
        let at = event.get("Time").and_then(Value::as_str).and_then(parse_iso_time).unwrap_or(0);
        let data = event.get("Data");
        let field = |name: &str| -> Option<String> {
            match data?.get(name)? {
                Value::String(text) => Some(text.trim().to_string()),
                Value::Number(number) => Some(number.to_string()),
                _ => None,
            }
        };
        let number = |name: &str| field(name).and_then(|text| text.parse::<u64>().ok());
        match id {
            100 => {
                if let Some(ms) = number("BootTime") {
                    if at >= latest_boot {
                        latest_boot = at;
                        info.last_boot_ms = Some(ms);
                    }
                    info.measured = true;
                }
            }
            101 => {
                let name = field("Name").unwrap_or_default();
                let Some(degradation_ms) = number("DegradationTime") else {
                    continue;
                };
                let exe = file_name(&name).to_lowercase();
                if exe.is_empty() {
                    continue;
                }
                info.measured = true;
                let app = SlowApp { exe: exe.clone(), friendly: field("FriendlyName").unwrap_or_default(), degradation_ms, at };
                match apps.get(&exe) {
                    Some(known) if known.at >= at => {}
                    _ => {
                        apps.insert(exe, app);
                    }
                }
            }
            _ => {}
        }
    }
    info.slow = apps.into_values().collect();
    info.slow.sort_by(|a, b| b.degradation_ms.cmp(&a.degradation_ms).then_with(|| a.exe.cmp(&b.exe)));
    Ok(info)
}

/// `2026-12-20T08:01:02.1234567Z` → secondes depuis 1970 (UTC). Ignore les fractions et le fuseau ; `None` si le début n'est pas une date.
fn parse_iso_time(text: &str) -> Option<i64> {
    let text = text.trim();
    let (date, time) = text.split_once('T')?;
    let mut d = date.split('-');
    let (year, month, day): (i64, u32, u32) = (d.next()?.parse().ok()?, d.next()?.parse().ok()?, d.next()?.parse().ok()?);
    let mut t = time.split(['.', 'Z', '+']).next()?.split(':');
    let (hour, minute, second): (i64, i64, i64) = (t.next()?.parse().ok()?, t.next()?.parse().ok()?, t.next()?.parse().ok()?);
    if !(1990..=2100).contains(&year) || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    Some(days_from_civil(year, month, day) * 86_400 + hour * 3600 + minute * 60 + second)
}

/// Nom de fichier d'un chemin Windows ou Unix (`C:\x\Foo.exe` → `Foo.exe`).
fn file_name(path: &str) -> &str {
    path.trim().trim_matches('"').rsplit(['\\', '/']).next().unwrap_or("")
}

/// Minuscules, lettres et chiffres seulement.
fn squash(text: &str) -> String {
    text.chars().flat_map(char::to_lowercase).filter(|c| c.is_alphanumeric()).collect()
}

/// Millisecondes → « 4,2 s ».
pub fn seconds_text(ms: u64) -> String {
    format!("{:.1} s", ms as f64 / 1000.0).local_decimal()
}

/// Le relevé qui concerne une entrée de démarrage : même nom de fichier que sa commande, sinon nom affiché voisin du sien
/// (4 caractères au moins de part et d'autre, pour ne pas confondre des noms courts).
pub fn slow_app_for<'a>(entry: &Entry, info: &'a BootInfo) -> Option<&'a SlowApp> {
    let exe = super::first_path(&entry.command)
        .map(|p| file_name(&p).to_lowercase())
        .or_else(|| entry.command.split_whitespace().next().map(|c| file_name(c).to_lowercase()))
        .unwrap_or_default();
    let wanted = squash(&entry.name);
    info.slow.iter().find(|app| !exe.is_empty() && app.exe == exe).or_else(|| {
        info.slow.iter().find(|app| {
            let friendly = squash(&app.friendly);
            wanted.chars().count() >= 4 && friendly.chars().count() >= 4 && (friendly.contains(&wanted) || wanted.contains(&friendly))
        })
    })
}

/// Texte de la colonne « Impact au démarrage » d'une entrée (la mesure existe : voir `BootInfo::measured`).
pub fn impact_text(entry: &Entry, info: &BootInfo) -> String {
    if !entry.enabled {
        return tr("Désactivé", "Disabled").into();
    }
    match slow_app_for(entry, info) {
        Some(app) => tf!("Ralentit le démarrage de {}", "Slows the startup by {}", seconds_text(app.degradation_ms)),
        None => tr("Aucun ralentissement signalé", "No slowdown reported").into(),
    }
}

/// Phrase de `systemd-analyze` : « Startup finished in 3.2s (firmware) + 8.4s (userspace) = 15.6s » (les durées longues
/// s'écrivent « 1min 6.5s »). Renvoie « 15,6 s (dont 8,4 s une fois le noyau démarré) » ; `None` si la ligne n'a pas cette
/// forme (autre langue, autre outil).
pub fn parse_systemd_analyze(text: &str) -> Option<String> {
    let line = text.lines().find(|l| l.contains("Startup finished in"))?;
    let (parts, total) = line.split_once(" = ")?;
    let total = duration_text(duration_seconds(total)?);
    let userspace = parts
        .split(" + ")
        .find_map(|p| p.strip_suffix("(userspace)").and_then(duration_seconds))
        .map(duration_text);
    Some(match userspace {
        Some(user) => tf!("{total} (dont {user} une fois le noyau démarré)", "{total} (of which {user} once the kernel has started)"),
        None => total,
    })
}

/// `15.6s`, `850ms`, `1min 6.5s` → secondes. `None` si un mot n'est pas une durée.
fn duration_seconds(text: &str) -> Option<f64> {
    let mut total = 0.0;
    let mut seen = false;
    for word in text.split_whitespace() {
        if word == "in" {
            continue;
        }
        let word = word.strip_prefix("in").unwrap_or(word);
        total += if let Some(ms) = word.strip_suffix("ms") {
            ms.parse::<f64>().ok()? / 1000.0
        } else if let Some(min) = word.strip_suffix("min") {
            min.parse::<f64>().ok()? * 60.0
        } else {
            word.strip_suffix('s')?.parse::<f64>().ok()?
        };
        seen = true;
    }
    seen.then_some(total)
}

/// 15.6 → « 15,6 s » ; 66.5 → « 1 min 7 s ».
fn duration_text(seconds: f64) -> String {
    if seconds >= 60.0 {
        let whole = seconds.round() as u64;
        return format!("{} min {} s", whole / 60, whole % 60);
    }
    format!("{:.1} s", (seconds * 10.0 + 1e-9).round() / 10.0).local_decimal()
}

#[cfg(test)]
mod tests {
    use super::*;

    const EVENTS: &str = r#"[
      {"Id":100,"Time":"2026-12-20T08:01:02.1234567Z","Data":{"BootTime":"45300","MainPathBootTime":"30000"}},
      {"Id":100,"Time":"2026-12-10T08:00:00Z","Data":{"BootTime":"61000"}},
      {"Id":101,"Time":"2026-12-20T08:01:40Z","Data":{"Name":"OneDrive.exe","FriendlyName":"Microsoft OneDrive","TotalTime":"9000","DegradationTime":"4200"}},
      {"Id":101,"Time":"2026-12-10T08:01:40Z","Data":{"Name":"OneDrive.exe","FriendlyName":"Microsoft OneDrive","DegradationTime":"9900"}},
      {"Id":101,"Time":"2026-12-20T08:01:41Z","Data":{"Name":"C:\\Program Files\\Spotify\\Spotify.exe","FriendlyName":"Spotify","DegradationTime":6100}},
      {"Id":101,"Time":"2026-12-20T08:01:42Z","Data":{"Name":"","DegradationTime":"100"}},
      {"Id":101,"Time":"2026-12-20T08:01:43Z","Data":{"Name":"cassé.exe"}},
      {"Id":999,"Time":"2026-12-20T08:01:44Z","Data":{}}
    ]"#;

    fn entry(name: &str, command: &str, enabled: bool) -> Entry {
        Entry { id: name.into(), name: name.into(), command: command.into(), origin: "test".into(), enabled }
    }

    #[test]
    fn events_become_the_last_boot_and_the_latest_report_of_each_program() {
        let info = parse_boot_events(EVENTS).unwrap();
        assert!(info.measured);
        assert_eq!(info.last_boot_ms, Some(45_300), "le démarrage le plus récent");
        let apps: Vec<(&str, u64)> = info.slow.iter().map(|a| (a.exe.as_str(), a.degradation_ms)).collect();
        assert_eq!(apps, [("spotify.exe", 6100), ("onedrive.exe", 4200)], "relevé le plus récent de chaque programme, du plus lent au moins lent");
        assert_eq!(info.slow[1].friendly, "Microsoft OneDrive");
    }

    #[test]
    fn a_single_event_is_an_object_and_junk_is_an_error() {
        let one = parse_boot_events(r#"{"Id":101,"Time":"2026-12-20T08:01:41Z","Data":{"Name":"a.exe","DegradationTime":"1500"}}"#).unwrap();
        assert_eq!(one.slow.len(), 1);
        let none = parse_boot_events("[]").unwrap();
        assert!(!none.measured && none.slow.is_empty(), "aucun événement : rien de mesuré");
        assert!(parse_boot_events("pas du json").is_err());
        assert!(parse_boot_events("").is_err());
    }

    #[test]
    fn entries_are_matched_by_file_name_then_by_display_name() {
        let info = parse_boot_events(EVENTS).unwrap();
        let spotify = entry("Spotify", r#""C:\Users\x\AppData\Roaming\Spotify\Spotify.exe" --autostart"#, true);
        assert_eq!(slow_app_for(&spotify, &info).unwrap().exe, "spotify.exe");
        assert_eq!(impact_text(&spotify, &info), "Ralentit le démarrage de 6,1 s");
        // Entrée au nom différent du fichier : rapprochée par le nom affiché.
        let onedrive = entry("OneDrive", r#""C:\Program Files\Microsoft OneDrive\OneDriveLauncher.exe" /background"#, true);
        assert_eq!(slow_app_for(&onedrive, &info).unwrap().exe, "onedrive.exe");
        assert_eq!(impact_text(&onedrive, &info), "Ralentit le démarrage de 4,2 s");
        // Un nom trop court n'est jamais rapproché par son nom affiché.
        let short = entry("OD", "od-helper.exe", true);
        assert!(slow_app_for(&short, &info).is_none());
        let other = entry("Outil perso", r"C:\Outils\perso.exe", true);
        assert_eq!(impact_text(&other, &info), "Aucun ralentissement signalé");
        assert_eq!(impact_text(&entry("Spotify", "spotify.exe", false), &info), "Désactivé");
    }

    #[test]
    fn durations_are_written_in_french() {
        assert_eq!(seconds_text(4200), "4,2 s");
        assert_eq!(seconds_text(45_300), "45,3 s");
        assert_eq!(seconds_text(0), "0,0 s");
        assert_eq!(parse_iso_time("2026-12-20T08:01:02.1234567Z"), Some(days_from_civil(2026, 12, 20) * 86_400 + 8 * 3600 + 60 + 2));
        assert_eq!(parse_iso_time("nope"), None);
    }

    #[test]
    fn systemd_analyze_gives_the_total_and_the_userspace_part() {
        let text = "Startup finished in 3.210s (firmware) + 2.1s (loader) + 1.9s (kernel) + 8.4s (userspace) = 15.6s\ngraphical.target reached after 8.3s in userspace.\n";
        assert_eq!(parse_systemd_analyze(text).as_deref(), Some("15,6 s (dont 8,4 s une fois le noyau démarré)"));
        assert_eq!(parse_systemd_analyze("Startup finished in 1.2s (kernel) + 850ms (userspace) = 2.0s").as_deref(), Some("2,0 s (dont 0,9 s une fois le noyau démarré)"));
        assert_eq!(parse_systemd_analyze("Startup finished in 2.5s (kernel) + 4.0s (userspace) = 1min 6.5s").as_deref(), Some("1 min 7 s (dont 4,0 s une fois le noyau démarré)"));
        assert_eq!(parse_systemd_analyze("Démarrage terminé en 3 s"), None);
        assert_eq!(parse_systemd_analyze(""), None);
    }
}
