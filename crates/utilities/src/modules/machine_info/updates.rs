//! Mises à jour en attente : `apt` ou `dnf` sous Linux, le service Windows Update (COM, via PowerShell) sous Windows,
//! `softwareupdate` sous macOS. Les lecteurs de sortie sont des fonctions pures ; la lecture ne installe rien.

use multitool_core::i18n::tr;
use multitool_core::tf;
use multitool_core::{command_text, hidden_command};

/// Mises à jour trouvées.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Pending {
    pub tool: &'static str,
    pub total: usize,
    /// Parmi elles, celles que le système classe comme mises à jour de sécurité (quand il le dit).
    pub security: usize,
    /// Intitulés (paquets ou mises à jour), dans l'ordre reçu.
    pub titles: Vec<String>,
}

impl Pending {
    /// Valeur de la ligne du tableau.
    pub fn summary(&self) -> String {
        match (self.total, self.security) {
            (0, _) => tf!("aucune en attente (d'après {})", "none pending (according to {})", self.tool),
            (n, 0) => tf!("{n} en attente (d'après {})", "{n} pending (according to {})", self.tool),
            (n, s) => tf!("{n} en attente dont {s} de sécurité (d'après {})", "{n} pending, {s} of them security updates (according to {})", self.tool),
        }
    }

    /// Texte du détail : les premiers intitulés.
    pub fn list(&self, max: usize) -> String {
        let mut text = self.titles.iter().take(max).map(|t| format!("  {t}")).collect::<Vec<_>>().join("\n");
        if self.titles.len() > max {
            text.push_str(&tf!("\n  … et {} autre(s)", "\n  … and {} more", self.titles.len() - max));
        }
        text
    }

    /// Conseil quand il y en a.
    pub fn advice(&self) -> Option<String> {
        if self.total == 0 {
            return None;
        }
        Some(if self.security > 0 {
            tf!("{} mise(s) à jour de sécurité en attente : installez-les rapidement.", "{} pending security update(s): install them quickly.", self.security)
        } else {
            tf!("{} mise(s) à jour en attente : installez-les à l'occasion.", "{} pending update(s): install them when convenient.", self.total)
        })
    }
}

/// Lit `apt list --upgradable` (une ligne `paquet/suite version arch [...]` par mise à jour ; les titres traduits sont ignorés).
pub fn parse_apt(text: &str) -> Pending {
    let mut pending = Pending { tool: "apt", ..Pending::default() };
    for line in text.lines() {
        let mut words = line.split_whitespace();
        let (Some(first), Some(version), Some(_arch)) = (words.next(), words.next(), words.next()) else { continue };
        let Some((name, suite)) = first.split_once('/') else { continue };
        if name.is_empty() || !line.contains('[') {
            continue;
        }
        pending.total += 1;
        if suite.split(',').any(|s| s.ends_with("-security")) {
            pending.security += 1;
        }
        pending.titles.push(format!("{name} {version}"));
    }
    pending
}

/// Lit `dnf check-update` : une ligne `paquet.arch  version  dépôt` par mise à jour, jusqu'à la première ligne vide ou « Obsoleting ».
pub fn parse_dnf(text: &str) -> Pending {
    let mut pending = Pending { tool: "dnf", ..Pending::default() };
    for line in text.lines() {
        let words: Vec<&str> = line.split_whitespace().collect();
        if words.is_empty() && pending.total > 0 {
            break;
        }
        if words.len() == 3 && words[0].contains('.') && !words[0].starts_with("Obsoleting") && words[1].chars().next().is_some_and(|c| c.is_ascii_digit()) {
            pending.total += 1;
            if words[2].to_ascii_lowercase().contains("security") {
                pending.security += 1;
            }
            pending.titles.push(format!("{} {}", words[0], words[1]));
        }
    }
    pending
}

/// Lit la sortie du script Windows : une ligne `S|intitulé` (sécurité) ou `O|intitulé` (autre) par mise à jour.
pub fn parse_windows(text: &str) -> Pending {
    let mut pending = Pending { tool: "Windows Update", ..Pending::default() };
    for line in text.lines() {
        let line = line.trim().trim_start_matches('\u{feff}');
        let Some((kind, title)) = line.split_once('|') else { continue };
        if !matches!(kind, "S" | "O") || title.trim().is_empty() {
            continue;
        }
        pending.total += 1;
        if kind == "S" {
            pending.security += 1;
        }
        pending.titles.push(title.trim().to_string());
    }
    pending
}

/// Lit `softwareupdate -l` : une ligne `* Label: nom` (ou `* nom` sur les anciennes versions) par mise à jour.
pub fn parse_macos(text: &str) -> Pending {
    let mut pending = Pending { tool: "softwareupdate", ..Pending::default() };
    for line in text.lines() {
        let Some(rest) = line.trim().strip_prefix("* ") else { continue };
        let title = rest.strip_prefix("Label:").unwrap_or(rest).trim();
        if title.is_empty() {
            continue;
        }
        pending.total += 1;
        if title.to_ascii_lowercase().contains("security") {
            pending.security += 1;
        }
        pending.titles.push(title.to_string());
    }
    pending
}

/// Interroge le système (Windows et macOS contactent le service de mise à jour : jusqu'à une minute).
pub fn collect() -> Result<Pending, String> {
    if cfg!(windows) {
        let script = "$r=(New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher().Search('IsInstalled=0 and IsHidden=0');foreach($u in $r.Updates){$s=($u.Categories|Where-Object{$_.Name -like '*Security*'}).Count -gt 0;\"$(if($s){'S'}else{'O'})|$($u.Title)\"}";
        let text = command_text("powershell", &["-NoProfile", "-Command", script]).ok_or(tr("PowerShell est introuvable.", "PowerShell cannot be found."))?;
        return Ok(parse_windows(&text));
    }
    if cfg!(target_os = "macos") {
        let text = command_text("softwareupdate", &["-l"]).ok_or(tr("« softwareupdate » est introuvable.", "“softwareupdate” cannot be found."))?;
        return Ok(parse_macos(&text));
    }
    // LC_ALL=C : les en-têtes traduits d'apt ne gênent pas, mais la suite « -security » doit rester lisible telle quelle.
    if let Ok(output) = hidden_command("apt").env("LC_ALL", "C").args(["list", "--upgradable"]).output() {
        return Ok(parse_apt(&String::from_utf8_lossy(&output.stdout)));
    }
    if let Some(text) = command_text("dnf", &["-q", "check-update"]) {
        return Ok(parse_dnf(&text));
    }
    Err(tr("ni « apt » ni « dnf » n'est disponible sur ce système.", "neither “apt” nor “dnf” is available on this system.").into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn apt_lines_are_counted_with_security_updates() {
        let text = "Listing...\nopenssl/jammy-updates,jammy-security 3.0.2-0ubuntu1.18 amd64 [upgradable from: 3.0.2-0ubuntu1.15]\nvim/jammy-updates 2:8.2.3995-1ubuntu2.20 amd64 [upgradable from: 2:8.2.3995-1ubuntu2.18]\nlibc6/jammy-security 2.35-0ubuntu3.9 amd64 [upgradable from: 2.35-0ubuntu3.8]\n\nWARNING: apt does not have a stable CLI interface.\n";
        let pending = parse_apt(text);
        assert_eq!((pending.total, pending.security, pending.tool), (3, 2, "apt"));
        assert_eq!(pending.titles, vec!["openssl 3.0.2-0ubuntu1.18", "vim 2:8.2.3995-1ubuntu2.20", "libc6 2.35-0ubuntu3.9"]);
        assert_eq!(pending.summary(), "3 en attente dont 2 de sécurité (d'après apt)");
        assert!(pending.advice().unwrap().starts_with("2 mise(s) à jour de sécurité"));
        // Une sortie traduite ou vide ne produit pas de fausses mises à jour.
        assert_eq!(parse_apt("En train de lister...\n").total, 0);
        assert_eq!(parse_apt("").summary(), "aucune en attente (d'après apt)");
        assert_eq!(parse_apt("").advice(), None);
        let french = parse_apt("firefox/jammy-updates 120.0 amd64 [pouvant être mis à jour depuis : 119.0]\n");
        assert_eq!(french.total, 1);
    }

    #[test]
    fn dnf_updates_are_read_until_the_obsoleting_section() {
        let text = "\nkernel.x86_64                   6.5.6-300.fc39              updates\nopenssl-libs.x86_64   1:3.1.1-4.fc39   updates-security\n\nObsoleting Packages\nfoo.x86_64   1.0   updates\n    old.x86_64   0.9   @fedora\n";
        let pending = parse_dnf(text);
        assert_eq!((pending.total, pending.security), (2, 1));
        assert_eq!(pending.titles[0], "kernel.x86_64 6.5.6-300.fc39");
        assert_eq!(pending.summary(), "2 en attente dont 1 de sécurité (d'après dnf)");
        assert_eq!(parse_dnf("").total, 0);
    }

    #[test]
    fn windows_and_macos_outputs_are_read() {
        let windows = parse_windows("\u{feff}S|2024-01 Cumulative Update for Windows 11 (KB5034123)\nO|Windows Malicious Software Removal Tool\nbruit sans barre\nX|inconnu\nS|\n");
        assert_eq!((windows.total, windows.security, windows.tool), (2, 1, "Windows Update"));
        assert_eq!(windows.titles[1], "Windows Malicious Software Removal Tool");
        let mac = parse_macos("Software Update Tool\n\nFinding available software\nSoftware Update found the following new or updated software:\n* Label: macOS Sonoma 14.2.1-23C71\n\tTitle: macOS Sonoma 14.2.1, Version: 14.2.1, Size: 1.2GB, Recommended: YES, Action: restart,\n* Label: Safari17.2-Security\n");
        assert_eq!((mac.total, mac.security), (2, 1));
        assert_eq!(mac.titles[0], "macOS Sonoma 14.2.1-23C71");
        assert_eq!(parse_macos("No new software available.\n").total, 0);
    }

    #[test]
    fn the_list_is_shortened_with_a_count_of_the_rest() {
        let pending = Pending { tool: "apt", total: 5, security: 0, titles: (1..=5).map(|i| format!("p{i} 1.0")).collect() };
        assert_eq!(pending.list(3), "  p1 1.0\n  p2 1.0\n  p3 1.0\n  … et 2 autre(s)");
        assert_eq!(pending.list(9).lines().count(), 5);
        assert_eq!(pending.advice().unwrap(), "5 mise(s) à jour en attente : installez-les à l'occasion.");
    }
}
