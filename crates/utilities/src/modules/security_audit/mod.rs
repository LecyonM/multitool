//! « Audit de sécurité » : contrôle en **lecture seule** la configuration de la machine (pare-feu,
//! antivirus, chiffrement, accès à distance, ports ouverts…) et explique comment corriger chaque
//! point faible. Rien n'est modifié et rien n'est envoyé sur internet.
//!
//! Tout passe par l'interface [`Host`] (lecture de fichiers, lancement d'une commande), ce qui permet
//! de tester chaque contrôle avec un faux système, sur n'importe quel OS.
//!
//! - `host.rs` : le vrai système et le faux système d'essai ;
//! - `ports.rs` : ports en écoute ouverts à tout le réseau ;
//! - `windows.rs`, `linux.rs` : contrôles propres à chaque système.

mod host;
mod linux;
mod linux_deep;
mod network;
mod ports;
mod secrets;
mod windows;
mod windows_deep;

use multitool_core::i18n::tr;
use multitool_core::tf;
use host::{Host, Os, RealHost};
use multitool_core::{Field, Grid, Input, Output, Registry, Utility, UtilityError, UtilityInfo};

pub fn register(registry: &mut Registry) {
    registry.register(Box::new(SecurityAudit { host: Box::new(RealHost) }));
}

/// Gravité, de la pire à la meilleure (l'ordre sert au tri).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Critical,
    High,
    Medium,
    Low,
    Ok,
    Unknown,
}

impl Level {
    /// Libellé français du niveau de gravité (Critique, Élevé, Moyen, Faible, OK, Inconnu).
    fn label(self) -> &'static str {
        match self {
            Level::Critical => tr("Critique", "Critical"),
            Level::High => tr("Élevée", "High"),
            Level::Medium => tr("Moyenne", "Medium"),
            Level::Low => tr("Faible", "Low"),
            Level::Ok => tr("Conforme", "Compliant"),
            Level::Unknown => tr("Non vérifié", "Not checked"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub level: Level,
    pub title: String,
    pub detail: String,
    /// Marche à suivre pour corriger (vide si conforme).
    pub fix: String,
}

impl Finding {
    /// Constat « tout va bien » pour un contrôle réussi.
    pub fn ok(title: &str, detail: &str) -> Self {
        Self::new(Level::Ok, title, detail, "")
    }
    /// Constat « indisponible » quand le contrôle n'a pas pu être fait (droits insuffisants, fonction absente).
    pub fn unknown(title: &str, detail: &str) -> Self {
        Self::new(Level::Unknown, title, detail, "")
    }
    pub fn new(level: Level, title: &str, detail: &str, fix: &str) -> Self {
        Self { level, title: title.into(), detail: detail.into(), fix: fix.into() }
    }
}

pub struct SecurityAudit {
    host: Box<dyn Host>,
}

impl Utility for SecurityAudit {
    fn info(&self) -> UtilityInfo {
        UtilityInfo::new(
            "security_audit",
            tr("Audit de sécurité", "Security audit"),
            tr("Contrôle la configuration de cette machine (pare-feu, antivirus, chiffrement, accès à distance, ports ouverts, mises à jour) et indique comment corriger chaque point faible. Lecture seule : rien n'est modifié.", "Checks the configuration of this machine (firewall, antivirus, encryption, remote access, open ports, updates) and explains how to fix each weak point. Read-only: nothing is changed."),
            "Sécurité",
        ).watchable().order(10)
    }

    fn fields(&self) -> Vec<Field> {
        vec![Field::checkbox("show_ok", tr("Afficher aussi les contrôles réussis", "Also show the checks that passed"))]
    }

    fn run(&self, input: &Input) -> Result<Output, UtilityError> {
        Ok(report(self.host.as_ref(), input.bool("show_ok")))
    }
}

/// Lance tous les contrôles adaptés au système (Windows ou Linux, secrets, réseau, ports) et renvoie les constats triés du plus grave au moins grave.
pub fn audit(host: &dyn Host) -> Vec<Finding> {
    let mut findings = match host.os() {
        Os::Windows => {
            let mut f = windows::checks(host);
            f.extend(windows_deep::checks(host));
            f
        }
        Os::Linux => {
            let mut f = linux::checks(host);
            f.extend(linux_deep::checks(host));
            f
        }
        Os::Other => Vec::new(),
    };
    if host.os() != Os::Other {
        findings.extend(secrets::checks(host));
        findings.extend(network::checks(host));
    }
    findings.extend(ports::checks(host));
    findings.sort_by_key(|f| f.level);
    findings
}

/// Score sur 100 : chaque point critique retire 20, élevé 10, moyen 4, faible 1.
pub fn score(findings: &[Finding]) -> u32 {
    let penalty: u32 = findings
        .iter()
        .map(|f| match f.level {
            Level::Critical => 20,
            Level::High => 10,
            Level::Medium => 4,
            Level::Low => 1,
            _ => 0,
        })
        .sum();
    100u32.saturating_sub(penalty)
}

/// Note de A à E correspondant à un score sur 100.
fn grade(score: u32) -> &'static str {
    match score {
        90..=100 => "A",
        75..=89 => "B",
        60..=74 => "C",
        40..=59 => "D",
        _ => "E",
    }
}

/// Rapport d'audit de cette machine, sans les contrôles réussis (utilisé aussi par le rapport complet).
pub(crate) fn default_report() -> Output {
    report(&RealHost, false)
}

/// Construit le rapport d'audit : note, score, nombre de constats par gravité et détail, avec ou sans les contrôles réussis.
fn report(host: &dyn Host, show_ok: bool) -> Output {
    let findings = audit(host);
    let count = |levels: &[Level]| findings.iter().filter(|f| levels.contains(&f.level)).count();
    let (serious, medium, low) = (
        count(&[Level::Critical, Level::High]),
        count(&[Level::Medium]),
        count(&[Level::Low]),
    );
    let verdict = if serious > 0 {
        tr("Des points importants sont à corriger en priorité.", "Important issues need to be fixed first.")
    } else if medium + low > 0 {
        tr("Aucun point grave ; quelques améliorations sont possibles.", "No serious issue; a few improvements are possible.")
    } else {
        tr("Aucun point faible détecté par ces contrôles.", "No weak point detected by these checks.")
    };
    let mut grid = Grid::new(&[tr("Gravité", "Severity"), tr("Contrôle", "Check"), tr("Constat", "Finding"), tr("Comment corriger", "How to fix")]);
    for f in findings.iter().filter(|f| show_ok || f.level != Level::Ok) {
        grid.push(vec![f.level.label().into(), f.title.clone(), f.detail.clone(), f.fix.clone()]);
    }
    let points = score(&findings);
    let table = vec![
        (tr("Système", "System"), host.os().label().to_string()),
        (tr("Score de sécurité", "Security score"), tf!("{points} / 100 (note {})", "{points} / 100 (grade {})", grade(points))),
        (tr("Contrôles effectués", "Checks performed"), findings.len().to_string()),
        (tr("Points graves (critique, élevée)", "Serious issues (critical, high)"), serious.to_string()),
        (tr("Points moyens", "Medium issues"), medium.to_string()),
        (tr("Points faibles", "Low issues"), low.to_string()),
        (tr("Non vérifiés", "Not checked"), count(&[Level::Unknown]).to_string()),
        (tr("Bilan", "Summary"), verdict.to_string()),
    ];
    let mut text = String::from(
        tr("Cet audit ne couvre que des réglages courants : il ne remplace ni un antivirus, ni les mises à jour, ni un audit professionnel. \
         « Non vérifié » signifie que le système n'a pas répondu (souvent faute de droits administrateur) : cela ne veut pas dire que tout va bien.", "This audit only covers common settings: it does not replace an antivirus, updates or a professional audit. “Not checked” means the system did not answer (often for lack of administrator rights): it does not mean everything is fine."),
    );
    if grid.rows.is_empty() {
        text.push_str(tr("\n\nAucun point à corriger.", "\n\nNothing to fix."));
    } else {
        let first: Vec<String> = findings
            .iter()
            .filter(|f| f.level < Level::Ok && !f.fix.is_empty())
            .take(3)
            .enumerate()
            .map(|(i, f)| tf!("{}. {} : {}", "{}. {}: {}", i + 1, f.title, f.fix))
            .collect();
        if !first.is_empty() {
            text.push_str(tr("\n\nÀ faire en premier :\n", "\n\nTo do first:\n"));
            text.push_str(&first.join("\n"));
            text.push_str(tr("\n\nRelancez l'audit après correction : le bouton « Comparer » montre ce qui a changé depuis le dernier relevé.", "\n\nRun the audit again after fixing: the “Compare with the previous reading” button shows what changed since the last reading."));
        }
    }
    Output::table(table).with_grid(grid).with_text(text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use host::FakeHost;

    #[test]
    fn worst_findings_come_first_and_ok_ones_are_hidden_by_default() {
        let host = FakeHost::windows(&[("smb1", "True"), ("uac", "1"), ("fw.Public", "False")]);
        let out = report(&host, false);
        let grid = out.grid.unwrap();
        assert_eq!(grid.rows[0][0], "Critique");
        assert!(grid.rows.iter().all(|r| r[0] != "Conforme"));
        assert!(out.table.iter().any(|e| e.label.starts_with("Points graves") && e.value == "2"));
        let all = report(&host, true).grid.unwrap();
        assert!(all.rows.iter().any(|r| r[0] == "Conforme"));
        assert!(all.rows.len() > grid.rows.len());
    }

    #[test]
    fn every_problem_explains_how_to_fix_it() {
        for host in [
            FakeHost::windows(&[("defender.rt", "False"), ("smb1", "True"), ("rdp.deny", "0"), ("rdp.nla", "0"), ("guest", "True"), ("autologon", "1"), ("secureboot", "False"), ("hotfix.days", "400"), ("bitlocker", "Off"), ("uac", "0")]),
            FakeHost::linux_bad(),
        ] {
            for f in audit(&host).iter().filter(|f| f.level < Level::Ok) {
                assert!(!f.fix.is_empty(), "pas de correction pour « {} »", f.title);
                assert!(!f.detail.is_empty());
            }
        }
    }

    #[test]
    fn windows_audit_merges_basic_and_advanced_checks() {
        let host = FakeHost::windows(&[("smb1", "True")]).deep_windows("wdigest=1\nautorun=HKCU:|U|powershell -enc AA\nadmin=a|U|L\n");
        let findings = audit(&host);
        assert!(findings.iter().any(|f| f.title == "Protocole SMBv1"));
        assert!(findings.iter().any(|f| f.title.starts_with("WDigest") && f.level == Level::Critical));
        assert!(findings.iter().any(|f| f.title.starts_with("Programmes suspects lancés")));
        assert!(findings.iter().filter(|f| f.level < Level::Ok).all(|f| !f.fix.is_empty()));
        assert!(findings.len() >= 20, "{}", findings.len());
    }

    #[test]
    fn linux_audit_covers_persistence_hardening_secrets_and_network() {
        let mut host = FakeHost::linux_bad();
        host.files.insert("/etc/ld.so.preload".into(), "/lib/x.so\n".into());
        host.files.insert("/home/eliot/.aws/credentials".into(), "aws_secret_access_key=x".into());
        host.files.insert("/etc/hosts".into(), "0.0.0.0 update.kaspersky.com\n".into());
        let titles: Vec<String> = audit(&host).into_iter().map(|f| f.title).collect();
        for t in ["Bibliothèque préchargée dans tous les programmes", "Identifiants stockés en clair", "Fichier hosts : sites de sécurité ou de mises à jour détournés", "Droits sudo sans mot de passe"] {
            assert!(titles.iter().any(|x| x == t || x.starts_with(t)), "{t} absent de {titles:?}");
        }
    }

    #[test]
    fn a_healthy_machine_has_no_problem() {
        let out = report(&FakeHost::linux_good(), false);
        assert!(out.grid.unwrap().rows.iter().all(|r| r[0] == "Non vérifié"));
        assert!(out.table.iter().any(|e| e.label == "Bilan" && e.value.starts_with("Aucun")));
    }

    #[test]
    fn real_machine_audit_runs_and_is_read_only() {
        let out = report(&RealHost, true);
        assert!(!out.grid.unwrap().rows.is_empty() || out.table.len() == 7);
    }

    #[test]
    fn the_score_drops_with_severity_and_comes_with_priorities() {
        let f = |level| Finding::new(level, "t", "d", "corriger");
        assert_eq!(score(&[f(Level::Ok), f(Level::Unknown)]), 100);
        assert_eq!(score(&[f(Level::Critical), f(Level::High), f(Level::Medium), f(Level::Low)]), 65);
        assert_eq!(score(&vec![f(Level::Critical); 10]), 0);
        assert_eq!(grade(65), "C");
        assert_eq!(grade(95), "A");
        assert_eq!(grade(0), "E");
        let out = report(&FakeHost::linux_bad(), false);
        assert!(out.text.contains("À faire en premier"));
        assert!(out.table.iter().any(|e| e.label == "Score de sécurité"));
    }


    #[test]
    fn the_english_report_has_english_labels_findings_and_advice() {
        use multitool_core::{with_lang, Lang};
        with_lang(Lang::En, || {
            let out = report(&FakeHost::linux_bad(), false);
            let label = |k: &str| out.table.iter().find(|e| e.label == k).map(|e| e.value.clone());
            assert_eq!(label("System").as_deref(), Some("Linux"));
            assert!(label("Security score").is_some_and(|v| v.contains("/ 100 (grade ")), "{:?}", out.table);
            for expected in ["Checks performed", "Serious issues (critical, high)", "Medium issues", "Low issues", "Not checked", "Summary"] {
                assert!(label(expected).is_some(), "{expected} absent de {:?}", out.table);
            }
            assert_eq!(label("Summary").as_deref(), Some("Important issues need to be fixed first."));
            let grid = out.grid.as_ref().unwrap();
            assert_eq!(grid.columns, ["Severity", "Check", "Finding", "How to fix"]);
            assert_eq!(grid.rows[0][0], "Critical");
            assert!(out.text.contains("To do first:") && out.text.contains("Compare with the previous reading"), "{}", out.text);
            assert!(out.text.contains("“Not checked”"), "{}", out.text);
            // Le contrat avec le tableau de bord : la ligne « Serious issues » existe en anglais.
            assert!(out.table.iter().any(|e| e.label.starts_with("Serious issues") && e.value.parse::<u32>().is_ok()));
            let healthy = report(&FakeHost::linux_good(), false);
            assert!(healthy.grid.unwrap().rows.iter().all(|r| r[0] == "Not checked"));
            assert!(healthy.table.iter().any(|e| e.label == "Summary" && e.value.starts_with("No ")));
            assert_eq!(Level::Ok.label(), "Compliant");
        });
    }

    #[test]
    fn every_english_finding_is_fully_translated() {
        use multitool_core::{with_lang, Lang};
        with_lang(Lang::En, || {
            let accents = "àâäçéèêëîïôöùûüÿœÀÂÄÇÉÈÊËÎÏÔÖÙÛÜŒ";
            let hosts = [
                FakeHost::windows(&[("defender.rt", "False"), ("smb1", "True"), ("rdp.deny", "0"), ("rdp.nla", "0"), ("guest", "True"), ("autologon", "1"), ("secureboot", "False"), ("hotfix.days", "400"), ("bitlocker", "Off"), ("uac", "0"), ("fw.Public", "False")])
                    .deep_windows("wdigest=1\nautorun=HKCU:|U|powershell -enc AA\nadmin=a|U|L\nadmin=b|U|L\nadmin=c|U|L\nnopwd=bob\npwdnever=eve\nshare=Docs|C:\\Docs|1\nproxy.on=1\nproxy.server=10.0.0.1:8080\nllmnr=default\nnetbios.on=2\neventlog=Stopped\nodd=C:\\Users\\x\\AppData\\Local\\Temp\\a.pdf.exe|10\nexcl=C:\\Temp\\\nwmi=CommandLine|Evil\nsmartscreen=Off\nlsa.ppl=0\nworking=1\n"),
                FakeHost::linux_bad(),
                FakeHost::linux_good(),
            ];
            for host in &hosts {
                for f in audit(host) {
                    let text = format!("{} | {} | {}", f.title, f.detail, f.fix);
                    assert!(!text.chars().any(|c| accents.contains(c)), "texte français restant : {text}");
                }
            }
            let windows = audit(&hosts[0]);
            let titles: Vec<&str> = windows.iter().map(|f| f.title.as_str()).collect();
            for expected in ["SMBv1 protocol", "WDigest: clear-text passwords in memory", "Suspicious programs launched at startup", "Many local administrators", "Accounts without a required password", "Windows Firewall (public network)"] {
                assert!(titles.iter().any(|t| t.starts_with(expected)), "{expected} absent de {titles:?}");
            }
            let serious = windows.iter().filter(|f| f.level < Level::Ok).count();
            assert!(serious >= 10, "{serious}");
        });
    }
}
