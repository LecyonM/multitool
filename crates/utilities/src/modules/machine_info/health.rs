//! Santé des disques physiques (S.M.A.R.T.) : `smartctl` (smartmontools) sous Linux, `Get-PhysicalDisk` sous Windows,
//! `diskutil` sous macOS. Les lecteurs de sortie sont des fonctions pures, essayées sur des relevés réels.

use multitool_core::i18n::tr;
use multitool_core::tf;
use multitool_core::{command_text, format_size};
use serde_json::Value;

/// État général d'un disque.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Verdict {
    Good,
    Warning,
    Bad,
    Unknown,
}

impl Verdict {
    /// Libellé français.
    pub fn label(self) -> &'static str {
        match self {
            Verdict::Good => tr("Bon état", "Good condition"),
            Verdict::Warning => tr("À surveiller", "Needs attention"),
            Verdict::Bad => tr("Défaillant", "Failing"),
            Verdict::Unknown => tr("Inconnu", "Unknown"),
        }
    }
}

/// Ce qu'on sait de la santé d'un disque physique.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiskHealth {
    pub name: String,
    pub kind: String,
    pub size: Option<u64>,
    pub verdict: Verdict,
    pub details: Vec<String>,
}

impl DiskHealth {
    /// Libellé et valeur de la ligne du tableau.
    pub fn row(&self) -> (String, String) {
        let mut head = self.name.clone();
        if !self.kind.is_empty() {
            head = format!("{head} ({}{})", self.kind, self.size.map(|s| format!(", {}", format_size(s))).unwrap_or_default());
        } else if let Some(size) = self.size {
            head = format!("{head} ({})", format_size(size));
        }
        let detail = if self.details.is_empty() { String::new() } else { tf!(" : {}", ": {}", self.details.join(", ")) };
        (tr("Santé du disque", "Disk health").to_string(), format!("{head} — {}{detail}", self.verdict.label()))
    }

    /// Conseil quand le disque n'est pas en bon état.
    pub fn advice(&self) -> Option<String> {
        match self.verdict {
            Verdict::Bad => Some(tf!("Disque « {} » signalé défaillant : sauvegardez vos données tout de suite, puis remplacez-le.", "Disk “{}” reported as failing: back up your data right away, then replace it.", self.name)),
            Verdict::Warning => Some(tf!("Disque « {} » à surveiller ({}) : vérifiez vos sauvegardes et suivez son évolution.", "Disk “{}” needs attention ({}): check your backups and follow its evolution.", self.name, self.details.join(", "))),
            _ => None,
        }
    }
}

/// Noms des périphériques listés par `smartctl --scan -j`.
pub fn parse_scan(json: &str) -> Vec<String> {
    let Ok(value) = serde_json::from_str::<Value>(json) else { return Vec::new() };
    value["devices"].as_array().map(|list| list.iter().filter_map(|d| d["name"].as_str().map(str::to_string)).collect()).unwrap_or_default()
}

/// Premier message d'erreur de `smartctl` (droits insuffisants, périphérique inaccessible…), s'il y en a un.
pub fn smartctl_error(json: &str) -> Option<String> {
    let value: Value = serde_json::from_str(json).ok()?;
    value["smartctl"]["messages"].as_array()?.iter().find(|m| m["severity"] == "error").and_then(|m| m["string"].as_str()).map(str::to_string)
}

/// Note un constat inquiétant : le disque passe « à surveiller » s'il était bon ou inconnu (jamais en dessous de son état actuel).
fn flag(verdict: &mut Verdict, details: &mut Vec<String>, text: String) {
    if matches!(*verdict, Verdict::Good | Verdict::Unknown) {
        *verdict = Verdict::Warning;
    }
    details.push(text);
}

/// Lit la sortie de `smartctl -j -H -A -i` pour un disque ; `None` s'il n'y a aucune donnée de santé.
pub fn parse_smartctl(json: &str) -> Option<DiskHealth> {
    let v: Value = serde_json::from_str(json).ok()?;
    let name = v["model_name"].as_str().or_else(|| v["device"]["name"].as_str())?.trim().to_string();
    let passed = v["smart_status"]["passed"].as_bool();
    let nvme = v["nvme_smart_health_information_log"].as_object();
    if passed.is_none() && nvme.is_none() && v["ata_smart_attributes"].is_null() {
        return None;
    }
    let kind = if nvme.is_some() || v["device"]["protocol"] == "NVMe" {
        "NVMe"
    } else {
        match v["rotation_rate"].as_u64() {
            Some(0) => "SSD",
            Some(_) => tr("disque dur", "hard disk"),
            None => "",
        }
    };
    let mut details = Vec::new();
    let mut verdict = match passed {
        Some(true) => Verdict::Good,
        Some(false) => Verdict::Bad,
        None => Verdict::Unknown,
    };
    if let Some(log) = nvme {
        if log.get("critical_warning").and_then(Value::as_u64).unwrap_or(0) != 0 {
            verdict = Verdict::Bad;
            details.push(tr("alerte critique du disque", "critical disk alert").into());
        }
        if let Some(used) = log.get("percentage_used").and_then(Value::as_u64) {
            if used >= 90 {
                flag(&mut verdict, &mut details, tf!("usure {used} %", "wear {used} %"));
            } else {
                details.push(tf!("usure {used} %", "wear {used} %"));
            }
        }
        if let (Some(spare), Some(threshold)) = (log.get("available_spare").and_then(Value::as_u64), log.get("available_spare_threshold").and_then(Value::as_u64)) {
            if spare <= threshold {
                flag(&mut verdict, &mut details, tf!("réserve de remplacement {spare} % (seuil {threshold} %)", "replacement reserve {spare} % (threshold {threshold} %)"));
            }
        }
        if let Some(errors) = log.get("media_errors").and_then(Value::as_u64).filter(|e| *e > 0) {
            flag(&mut verdict, &mut details, tf!("{errors} erreur(s) de support", "{errors} media error(s)"));
        }
    }
    if let Some(table) = v["ata_smart_attributes"]["table"].as_array() {
        for (id, label) in [(5u64, tr("secteurs réalloués", "reallocated sectors")), (197, tr("secteurs en attente", "pending sectors")), (198, tr("secteurs irrécupérables", "uncorrectable sectors"))] {
            let raw = table.iter().find(|a| a["id"].as_u64() == Some(id)).and_then(|a| a["raw"]["value"].as_u64()).unwrap_or(0);
            if raw > 0 {
                flag(&mut verdict, &mut details, format!("{raw} {label}"));
            }
        }
        if let Some(wear) = table.iter().find(|a| matches!(a["id"].as_u64(), Some(177 | 231 | 233))).and_then(|a| a["value"].as_u64()) {
            if wear <= 10 {
                flag(&mut verdict, &mut details, tf!("usure presque complète ({wear} % de vie restante)", "wear almost complete ({wear} % of life left)"));
            }
        }
    }
    if let Some(t) = v["temperature"]["current"].as_i64() {
        if t >= 60 {
            flag(&mut verdict, &mut details, tf!("{t} °C (chaud)", "{t} °C (hot)"));
        } else {
            details.push(format!("{t} °C"));
        }
    }
    if let Some(hours) = v["power_on_time"]["hours"].as_u64().or_else(|| nvme.and_then(|l| l.get("power_on_hours")).and_then(Value::as_u64)) {
        details.push(tf!("{hours} h de fonctionnement", "{hours} h of operation"));
    }
    Some(DiskHealth { name, kind: kind.to_string(), size: v["user_capacity"]["bytes"].as_u64(), verdict, details })
}

/// Lit le JSON de `Get-PhysicalDisk` complété des compteurs de fiabilité (objet unique ou liste).
pub fn parse_windows(json: &str) -> Vec<DiskHealth> {
    let Ok(value) = serde_json::from_str::<Value>(json.trim().trim_start_matches('\u{feff}')) else { return Vec::new() };
    let list: Vec<&Value> = match &value {
        Value::Array(items) => items.iter().collect(),
        Value::Object(_) => vec![&value],
        _ => Vec::new(),
    };
    list.into_iter()
        .filter_map(|d| {
            let name = d["Name"].as_str()?.trim().to_string();
            let health = d["Health"].as_str().unwrap_or("").to_ascii_lowercase();
            let operational = d["Op"].as_str().unwrap_or("");
            let mut verdict = match health.as_str() {
                "healthy" => Verdict::Good,
                "warning" => Verdict::Warning,
                "unhealthy" => Verdict::Bad,
                _ => Verdict::Unknown,
            };
            let mut details = Vec::new();
            if !operational.is_empty() && !operational.eq_ignore_ascii_case("ok") {
                details.push(tf!("état : {operational}", "state: {operational}"));
            }
            if let Some(t) = d["Temp"].as_i64().filter(|t| *t > 0) {
                if t >= 60 && verdict == Verdict::Good {
                    verdict = Verdict::Warning;
                }
                details.push(format!("{t} °C"));
            }
            if let Some(wear) = d["Wear"].as_u64() {
                if wear >= 90 && verdict == Verdict::Good {
                    verdict = Verdict::Warning;
                }
                details.push(tf!("usure {wear} %", "wear {wear} %"));
            }
            let errors = d["ReadErr"].as_u64().unwrap_or(0) + d["WriteErr"].as_u64().unwrap_or(0);
            if errors > 0 {
                if verdict == Verdict::Good {
                    verdict = Verdict::Warning;
                }
                details.push(tf!("{errors} erreur(s) non corrigée(s)", "{errors} uncorrected error(s)"));
            }
            if let Some(hours) = d["Hours"].as_u64() {
                details.push(tf!("{hours} h de fonctionnement", "{hours} h of operation"));
            }
            let kind = match d["Type"].as_str().unwrap_or("") {
                "SSD" => "SSD",
                "HDD" => tr("disque dur", "hard disk"),
                "SCM" => tr("mémoire persistante", "persistent memory"),
                _ => "",
            };
            Some(DiskHealth { name, kind: kind.to_string(), size: d["Size"].as_u64(), verdict, details })
        })
        .collect()
}

/// Lit `diskutil info -all` (macOS) : un bloc par volume, seuls les disques physiques avec un état S.M.A.R.T. sont gardés.
pub fn parse_macos(text: &str) -> Vec<DiskHealth> {
    let mut seen = std::collections::BTreeSet::new();
    let mut out = Vec::new();
    for block in text.split("\n\n") {
        let field = |key: &str| block.lines().find_map(|l| l.trim().strip_prefix(key)).map(|v| v.trim_start_matches(':').trim().to_string());
        let (Some(name), Some(status)) = (field("Device / Media Name"), field("SMART Status")) else { continue };
        if !seen.insert(name.clone()) {
            continue;
        }
        let verdict = match status.to_ascii_lowercase().as_str() {
            "verified" => Verdict::Good,
            "failing" => Verdict::Bad,
            _ => Verdict::Unknown,
        };
        let kind = match field("Solid State").as_deref() {
            Some("Yes") => "SSD",
            Some("No") => tr("disque dur", "hard disk"),
            _ => "",
        };
        out.push(DiskHealth { name, kind: kind.to_string(), size: None, verdict, details: Vec::new() });
    }
    out
}

/// Résultat d'une lecture sur cette machine : les disques et, à défaut, la raison pour laquelle on n'a rien lu.
#[derive(Debug, PartialEq, Eq)]
pub struct Collected {
    pub disks: Vec<DiskHealth>,
    pub note: Option<String>,
}

/// Lit la santé des disques physiques avec l'outil du système.
pub fn collect() -> Collected {
    if cfg!(windows) {
        let script = "$d=Get-PhysicalDisk|ForEach-Object{$r=$_|Get-StorageReliabilityCounter -ErrorAction SilentlyContinue;[pscustomobject]@{Name=$_.FriendlyName;Type=[string]$_.MediaType;Health=[string]$_.HealthStatus;Op=[string]$_.OperationalStatus;Size=$_.Size;Temp=$r.Temperature;Wear=$r.Wear;Hours=$r.PowerOnHours;ReadErr=$r.ReadErrorsUncorrected;WriteErr=$r.WriteErrorsUncorrected}};ConvertTo-Json -InputObject @($d)";
        return match command_text("powershell", &["-NoProfile", "-Command", script]).map(|t| parse_windows(&t)) {
            Some(disks) if !disks.is_empty() => Collected { disks, note: None },
            _ => Collected { disks: Vec::new(), note: Some(tr("lecture impossible (PowerShell ou « Get-PhysicalDisk » indisponible ; certains disques ne sont lisibles qu'en administrateur)", "cannot read (PowerShell or “Get-PhysicalDisk” unavailable; some disks can only be read as administrator)").into()) },
        };
    }
    if cfg!(target_os = "macos") {
        return match command_text("diskutil", &["info", "-all"]).map(|t| parse_macos(&t)) {
            Some(disks) if !disks.is_empty() => Collected { disks, note: None },
            _ => Collected { disks: Vec::new(), note: Some(tr("aucun état S.M.A.R.T. exposé par « diskutil » (disques externes ou virtuels)", "no S.M.A.R.T. state exposed by “diskutil” (external or virtual disks)").into()) },
        };
    }
    let Some(scan) = command_text("smartctl", &["--scan", "-j"]) else {
        return Collected { disks: Vec::new(), note: Some(tr("« smartctl » est absent : installez le paquet smartmontools pour lire la santé des disques", "“smartctl” is missing: install the smartmontools package to read the disk health").into()) };
    };
    let mut disks = Vec::new();
    let mut denied = None;
    for device in parse_scan(&scan) {
        let Some(report) = command_text("smartctl", &["-j", "-H", "-A", "-i", &device]) else { continue };
        match parse_smartctl(&report) {
            Some(disk) => disks.push(disk),
            None => denied = denied.or_else(|| smartctl_error(&report)),
        }
    }
    let note = if disks.is_empty() {
        Some(match denied {
            Some(error) => tf!("lecture refusée ({error}) : relancez Multitool avec les droits administrateur", "read refused ({error}): restart Multitool with administrator rights"),
            None => tr("aucun disque lisible par « smartctl »", "no disk readable by “smartctl”").into(),
        })
    } else {
        None
    };
    Collected { disks, note }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SSD_OK: &str = r#"{"device":{"name":"/dev/sda","protocol":"ATA"},"model_name":"Samsung SSD 860 EVO 500GB","user_capacity":{"bytes":500107862016},"rotation_rate":0,
      "smart_status":{"passed":true},"temperature":{"current":34},"power_on_time":{"hours":12000},
      "ata_smart_attributes":{"table":[{"id":5,"name":"Reallocated_Sector_Ct","value":100,"raw":{"value":0}},{"id":177,"name":"Wear_Leveling_Count","value":98,"raw":{"value":12}},{"id":197,"raw":{"value":0}},{"id":198,"raw":{"value":0}}]}}"#;

    #[test]
    fn a_healthy_ssd_is_good() {
        let disk = parse_smartctl(SSD_OK).unwrap();
        assert_eq!((disk.name.as_str(), disk.kind.as_str(), disk.size, disk.verdict), ("Samsung SSD 860 EVO 500GB", "SSD", Some(500_107_862_016), Verdict::Good));
        assert_eq!(disk.details, vec!["34 °C".to_string(), "12000 h de fonctionnement".to_string()]);
        assert_eq!(disk.advice(), None);
        let (label, value) = disk.row();
        assert_eq!(label, "Santé du disque");
        assert!(value.starts_with("Samsung SSD 860 EVO 500GB (SSD, ") && value.contains("— Bon état : 34 °C"), "{value}");
    }

    #[test]
    fn reallocated_sectors_make_a_disk_a_warning_and_a_failed_status_is_bad() {
        let sick = SSD_OK.replace(r#""id":5,"name":"Reallocated_Sector_Ct","value":100,"raw":{"value":0}"#, r#""id":5,"name":"Reallocated_Sector_Ct","value":100,"raw":{"value":8}"#);
        let disk = parse_smartctl(&sick).unwrap();
        assert_eq!(disk.verdict, Verdict::Warning);
        assert!(disk.details.contains(&"8 secteurs réalloués".to_string()));
        assert!(disk.advice().unwrap().contains("à surveiller"));
        let failed = SSD_OK.replace(r#""passed":true"#, r#""passed":false"#);
        let disk = parse_smartctl(&failed).unwrap();
        assert_eq!(disk.verdict, Verdict::Bad);
        assert!(disk.advice().unwrap().contains("sauvegardez vos données tout de suite"));
        let worn = SSD_OK.replace(r#""id":177,"name":"Wear_Leveling_Count","value":98"#, r#""id":177,"name":"Wear_Leveling_Count","value":7"#);
        assert!(parse_smartctl(&worn).unwrap().details.iter().any(|d| d.contains("usure presque complète (7 %")));
    }

    #[test]
    fn an_nvme_disk_is_read_from_its_health_log() {
        let json = r#"{"device":{"name":"/dev/nvme0","protocol":"NVMe"},"model_name":"WDC WDS100T3X0C","user_capacity":{"bytes":1000204886016},
          "smart_status":{"passed":true},"temperature":{"current":41},
          "nvme_smart_health_information_log":{"critical_warning":0,"temperature":41,"available_spare":100,"available_spare_threshold":10,"percentage_used":3,"media_errors":0,"power_on_hours":800}}"#;
        let disk = parse_smartctl(json).unwrap();
        assert_eq!((disk.kind.as_str(), disk.verdict), ("NVMe", Verdict::Good));
        assert_eq!(disk.details, vec!["usure 3 %".to_string(), "41 °C".to_string(), "800 h de fonctionnement".to_string()]);
        let worn = json.replace(r#""percentage_used":3"#, r#""percentage_used":95"#).replace(r#""media_errors":0"#, r#""media_errors":4"#);
        let disk = parse_smartctl(&worn).unwrap();
        assert_eq!(disk.verdict, Verdict::Warning);
        assert!(disk.details.contains(&"usure 95 %".to_string()) && disk.details.contains(&"4 erreur(s) de support".to_string()));
        let critical = json.replace(r#""critical_warning":0"#, r#""critical_warning":4"#);
        assert_eq!(parse_smartctl(&critical).unwrap().verdict, Verdict::Bad);
        let hot = json.replace(r#""current":41"#, r#""current":72"#);
        assert_eq!(parse_smartctl(&hot).unwrap().verdict, Verdict::Warning);
    }

    #[test]
    fn missing_data_and_permission_errors_are_understood() {
        let denied = r#"{"smartctl":{"exit_status":2,"messages":[{"string":"Smartctl open device: /dev/sda failed: Permission denied","severity":"error"}]},"device":{"name":"/dev/sda"}}"#;
        assert_eq!(parse_smartctl(denied), None);
        assert_eq!(smartctl_error(denied).as_deref(), Some("Smartctl open device: /dev/sda failed: Permission denied"));
        assert_eq!(smartctl_error(SSD_OK), None);
        assert_eq!(parse_smartctl("pas du json"), None);
        assert_eq!(parse_scan(r#"{"devices":[{"name":"/dev/sda","type":"sat"},{"name":"/dev/nvme0","type":"nvme"}]}"#), vec!["/dev/sda", "/dev/nvme0"]);
        assert!(parse_scan("{}").is_empty() && parse_scan("x").is_empty());
    }

    #[test]
    fn windows_disks_are_read_whether_one_or_several() {
        let many = r#"[{"Name":"Samsung SSD 970 EVO 1TB","Type":"SSD","Health":"Healthy","Op":"OK","Size":1000204886016,"Temp":38,"Wear":3,"Hours":4120,"ReadErr":0,"WriteErr":0},
                      {"Name":"ST2000DM008","Type":"HDD","Health":"Warning","Op":"OK","Size":2000398934016,"Temp":null,"Wear":null,"Hours":null,"ReadErr":3,"WriteErr":0}]"#;
        let disks = parse_windows(many);
        assert_eq!(disks.len(), 2);
        assert_eq!((disks[0].kind.as_str(), disks[0].verdict), ("SSD", Verdict::Good));
        assert_eq!(disks[0].details, vec!["38 °C", "usure 3 %", "4120 h de fonctionnement"]);
        assert_eq!((disks[1].kind.as_str(), disks[1].verdict), ("disque dur", Verdict::Warning));
        assert_eq!(disks[1].details, vec!["3 erreur(s) non corrigée(s)"]);
        let one = r#"{"Name":"Disque","Type":"Unspecified","Health":"Unhealthy","Op":"Lost Communication","Size":500000000000}"#;
        let disks = parse_windows(&format!("\u{feff}{one}"));
        assert_eq!((disks.len(), disks[0].verdict), (1, Verdict::Bad));
        assert!(disks[0].details.contains(&"état : Lost Communication".to_string()));
        assert!(parse_windows("").is_empty() && parse_windows("null").is_empty());
        let unknown = parse_windows(r#"{"Name":"Clé","Health":"Unknown","Op":"OK"}"#);
        assert_eq!(unknown[0].verdict, Verdict::Unknown);
        assert_eq!(unknown[0].row().1, "Clé — Inconnu");
    }

    #[test]
    fn macos_diskutil_blocks_are_read_once_per_physical_disk() {
        let text = "   Device Identifier:         disk0s1\n   Device / Media Name:       APPLE SSD AP0512Q\n   Solid State:               Yes\n   SMART Status:              Verified\n\n   Device Identifier:         disk0s2\n   Device / Media Name:       APPLE SSD AP0512Q\n   SMART Status:              Verified\n\n   Device Identifier:         disk3\n   Device / Media Name:       Disk Image\n   SMART Status:              Not Supported\n\n   Device Identifier:         disk1\n   Device / Media Name:       Backup HDD\n   Solid State:               No\n   SMART Status:              Failing\n";
        let disks = parse_macos(text);
        assert_eq!(disks.iter().map(|d| (d.name.as_str(), d.kind.as_str(), d.verdict)).collect::<Vec<_>>(), vec![
            ("APPLE SSD AP0512Q", "SSD", Verdict::Good),
            ("Disk Image", "", Verdict::Unknown),
            ("Backup HDD", "disque dur", Verdict::Bad),
        ]);
    }
}
