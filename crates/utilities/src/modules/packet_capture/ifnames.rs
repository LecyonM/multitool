//! Noms d'interfaces « comme dans ncpa.cpl » : sous Windows Npcap ne connaît que `\Device\NPF_{GUID}` et une description
//! du pilote (« Microsoft », « NdisWan Adapter »…). Le nom que l'utilisateur voit (« Wi-Fi », « Ethernet », « Tailscale »)
//! est dans le registre, sous la clé de connexion réseau portant le même GUID.

use std::collections::HashMap;

/// `\Device\NPF_{03AB5AE5-…}` → `{03AB5AE5-…}` (en majuscules), `None` si ce n'est pas un nom Npcap.
pub fn guid_of(device: &str) -> Option<String> {
    let start = device.find('{')?;
    let end = device[start..].find('}')? + start;
    Some(device[start..=end].to_uppercase())
}

/// Sortie de `reg query "HKLM\SYSTEM\CurrentControlSet\Control\Network\{4D36E972-…}" /s /v Name` :
/// une ligne de clé se terminant par `\{GUID}\Connection`, suivie de `    Name    REG_SZ    Wi-Fi`.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn parse_reg_names(text: &str) -> HashMap<String, String> {
    let mut names = HashMap::new();
    let mut current: Option<String> = None;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.to_uppercase().starts_with("HKEY_") {
            current = trimmed
                .strip_suffix("\\Connection")
                .and_then(|key| key.rsplit('\\').next())
                .filter(|g| g.starts_with('{'))
                .map(str::to_uppercase);
            continue;
        }
        if let (Some(guid), Some(rest)) = (&current, trimmed.strip_prefix("Name")) {
            if let Some((_, value)) = rest.trim_start().split_once("REG_SZ") {
                let value = value.trim();
                if !value.is_empty() {
                    names.insert(guid.clone(), value.to_string());
                }
            }
        }
    }
    names
}

/// Sortie de `Get-NetAdapter` mise en forme `{GUID}|Nom`.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn parse_pipe_names(text: &str) -> HashMap<String, String> {
    text.lines()
        .filter_map(|l| {
            let (guid, name) = l.trim().trim_start_matches('\u{feff}').split_once('|')?;
            let guid = guid.trim();
            (guid.starts_with('{') && !name.trim().is_empty()).then(|| (guid.to_uppercase(), name.trim().to_string()))
        })
        .collect()
}

/// Correspondance GUID → nom de connexion. Vide hors Windows ou en cas d'échec (on retombe alors sur la description du pilote).
pub fn connection_names() -> HashMap<String, String> {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        use std::process::Command;
        let run = |program: &str, args: &[&str]| {
            Command::new(program)
                .args(args)
                .creation_flags(0x0800_0000) // pas de fenêtre noire
                .output()
                .ok()
                .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        };
        // `chcp 65001` : reg.exe écrit alors en UTF-8 (sinon les accents d'un nom comme « Connexion au réseau local » sont abîmés).
        let key = r"HKLM\SYSTEM\CurrentControlSet\Control\Network\{4D36E972-E325-11CE-BFC1-08002BE10318}";
        let command = format!("chcp 65001 >nul & reg query \"{key}\" /s /v Name");
        let mut names = run("cmd", &["/C", &command]).map(|t| parse_reg_names(&t)).unwrap_or_default();
        if names.is_empty() {
            let script = "[Console]::OutputEncoding=[Text.Encoding]::UTF8; Get-NetAdapter -IncludeHidden | ForEach-Object { $_.InterfaceGuid + '|' + $_.Name }";
            names = run("powershell", &["-NoProfile", "-NonInteractive", "-Command", script]).map(|t| parse_pipe_names(&t)).unwrap_or_default();
        }
        names
    }
    #[cfg(not(windows))]
    {
        HashMap::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guid_is_extracted_from_npcap_device_names() {
        assert_eq!(guid_of(r"\Device\NPF_{03ab5ae5-5823-41ec-9130-1fa17798100f}").as_deref(), Some("{03AB5AE5-5823-41EC-9130-1FA17798100F}"));
        assert_eq!(guid_of("eth0"), None);
        assert_eq!(guid_of(r"\Device\NPF_Loopback"), None);
    }

    #[test]
    fn registry_output_gives_the_names_shown_in_ncpa() {
        let text = "\r\nHKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\Network\\{4D36E972-E325-11CE-BFC1-08002BE10318}\\{03AB5AE5-5823-41EC-9130-1FA17798100F}\\Connection\r\n    Name    REG_SZ    VMware Network Adapter VMnet1\r\n\r\nHKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\Network\\{4D36E972-E325-11CE-BFC1-08002BE10318}\\{B0C1D2E3-0000-4000-8000-000000000001}\\Connection\r\n    Name    REG_SZ    Wi-Fi\r\n\r\nHKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\Network\\{4D36E972-E325-11CE-BFC1-08002BE10318}\\{B0C1D2E3-0000-4000-8000-000000000002}\\Connection\r\n    Name    REG_SZ    Connexion au réseau local 2\r\n\r\nHKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\Network\\{4D36E972-E325-11CE-BFC1-08002BE10318}\\Descriptions\r\n    Name    REG_SZ    à ignorer\r\n\r\nFin de la recherche : 3 correspondance(s) trouvée(s).\r\n";
        let names = parse_reg_names(text);
        assert_eq!(names.len(), 3);
        assert_eq!(names["{03AB5AE5-5823-41EC-9130-1FA17798100F}"], "VMware Network Adapter VMnet1");
        assert_eq!(names["{B0C1D2E3-0000-4000-8000-000000000001}"], "Wi-Fi");
        assert_eq!(names["{B0C1D2E3-0000-4000-8000-000000000002}"], "Connexion au réseau local 2");
    }

    #[test]
    fn powershell_output_is_understood() {
        let names = parse_pipe_names("\u{feff}{aaaa-1}|Ethernet\r\n{BBBB-2}|Tailscale\r\nbruit\r\n");
        assert_eq!(names["{AAAA-1}"], "Ethernet");
        assert_eq!(names["{BBBB-2}"], "Tailscale");
        assert_eq!(names.len(), 2);
    }
}
