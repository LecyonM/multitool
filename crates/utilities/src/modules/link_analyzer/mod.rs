//! « Analyseur de liens et de courriels » : repère les signes d'hameçonnage (phishing) dans l'écriture d'un lien ou dans les
//! en-têtes d'un message. Le lien n'est jamais visité et rien n'est envoyé : tout se déduit du texte collé. Un résultat « rien
//! d'anormal » ne prouve pas qu'un lien ou un message soit sûr.

mod brands;
mod mail_check;
mod url_check;

use multitool_core::{Field, Grid, Input, Output, Utility, UtilityError, UtilityInfo};

pub fn register(registry: &mut multitool_core::Registry) {
    registry.register(Box::new(LinkAnalyzer));
}

pub struct LinkAnalyzer;

/// Gravité d'un constat (de la moins à la plus grave : l'ordre sert au tri et au verdict).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Info,
    Attention,
    Danger,
}

impl Severity {
    /// Libellé de la gravité (Info, Attention, DANGER).
    fn label(self) -> &'static str {
        match self {
            Severity::Info => "Info",
            Severity::Attention => "Attention",
            Severity::Danger => "DANGER",
        }
    }
}

/// Un constat : ce qui a été repéré et pourquoi c'est un signal.
#[derive(Debug, Clone)]
pub struct Finding {
    pub severity: Severity,
    pub text: String,
}

const MODES: [(&str, &str); 2] = [("link", "Un lien (adresse web)"), ("email", "Les en-têtes d'un courriel")];

impl Utility for LinkAnalyzer {
    fn info(&self) -> UtilityInfo {
        UtilityInfo::new(
            "link_analyzer",
            "Analyseur de liens et de courriels",
            "Repère les signes d'hameçonnage dans un lien (adresse déguisée, nom qui imite une marque, alphabets mélangés) ou dans les en-têtes d'un courriel (expéditeur, SPF/DKIM/DMARC, chemin). Le lien n'est pas visité.",
            "Sécurité",
        )
        .order(70)
    }

    fn fields(&self) -> Vec<Field> {
        vec![
            Field::select("mode", "Que voulez-vous analyser ?", &MODES),
            Field::textarea("text", "Le lien, ou les en-têtes complets du courriel (« Afficher l'original » dans la messagerie)")
                .placeholder("https://exemple.fr/…   ou   Received: from …\nFrom: …\nSubject: …"),
        ]
    }

    fn run(&self, input: &Input) -> Result<Output, UtilityError> {
        let text = input.string("text");
        if text.trim().is_empty() {
            return Err(UtilityError::InvalidInput("Collez le lien ou les en-têtes à analyser.".into()));
        }
        match input.string("mode").as_str() {
            "email" => {
                let report = mail_check::analyze(&text).map_err(UtilityError::InvalidInput)?;
                let path = hops_text(&report.hops);
                Ok(assemble(report.rows, report.findings, path, "ce message"))
            }
            _ => {
                let report = url_check::analyze(&text).map_err(UtilityError::InvalidInput)?;
                Ok(assemble(report.rows, report.findings, String::new(), "ce lien"))
            }
        }
    }
}

/// Verdict en une phrase selon les constats.
fn verdict(findings: &[Finding], subject: &str) -> String {
    let danger = findings.iter().filter(|f| f.severity == Severity::Danger).count();
    let attention = findings.iter().filter(|f| f.severity == Severity::Attention).count();
    if danger > 0 {
        format!("TRÈS SUSPECT : {danger} signal(aux) grave(s) sur {subject}. Ne cliquez pas, ne répondez pas, ne saisissez rien.")
    } else if attention >= 2 {
        format!("SUSPECT : {attention} signaux d'alerte sur {subject}. Vérifiez par un autre moyen (site officiel saisi à la main, appel) avant d'agir.")
    } else if attention == 1 {
        format!("À VÉRIFIER : un signal d'alerte sur {subject}.")
    } else {
        format!("Rien d'anormal repéré sur {subject}. Cela ne prouve pas qu'il soit sûr : cette analyse ne regarde que l'écriture, pas le contenu.")
    }
}

/// Chemin du message, une ligne par relais.
fn hops_text(hops: &[Vec<String>]) -> String {
    if hops.is_empty() {
        return String::new();
    }
    let mut text = String::from("Chemin du message (du premier relais à la boîte du destinataire) :\n");
    for hop in hops {
        let ip = if hop[2].is_empty() { String::new() } else { format!(" [{}]", hop[2]) };
        let date = if hop[4].is_empty() { String::new() } else { format!(" le {}", hop[4]) };
        text.push_str(&format!("  {}. {}{} → {}{}\n", hop[0], hop[1], ip, hop[3], date));
    }
    text
}

/// Assemble le résultat : verdict, lignes d'information, constats triés du plus grave au moins grave et texte complémentaire.
fn assemble(rows: Vec<(String, String)>, mut findings: Vec<Finding>, extra: String, subject: &str) -> Output {
    findings.sort_by_key(|f| std::cmp::Reverse(f.severity));
    let mut table = vec![("Verdict".to_string(), verdict(&findings, subject))];
    table.extend(rows);
    let mut output = Output::table(table);
    if !findings.is_empty() {
        let mut grid = Grid::new(&["Gravité", "Constat"]);
        for f in &findings {
            grid.push(vec![f.severity.label().to_string(), f.text.clone()]);
        }
        output = output.with_grid(grid);
    }
    let mut text = extra;
    if !text.is_empty() {
        text.push('\n');
    }
    text.push_str("Rien n'a été envoyé ni visité. Pour suivre les redirections d'un lien, utilisez l'outil « En-têtes HTTP » ; pour vérifier un mot de passe saisi sur un site douteux, l'outil « Mot de passe compromis ».");
    output.with_text(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(mode: &str, text: &str) -> Result<Output, UtilityError> {
        LinkAnalyzer.run(&Input::new().with("mode", mode).with("text", text))
    }

    fn verdict_of(out: &Output) -> String {
        out.table[0].value.clone()
    }

    #[test]
    fn links_get_a_verdict_and_a_sorted_table() {
        let bad = run("link", "https://www.paypal.com@paypa1-secure.top/login").unwrap();
        assert!(verdict_of(&bad).starts_with("TRÈS SUSPECT"));
        let grid = bad.grid.as_ref().unwrap();
        assert_eq!(grid.rows[0][0], "DANGER", "les constats graves viennent en premier");
        assert!(bad.text.contains("Rien n'a été envoyé ni visité"));
        let fine = run("link", "https://fr.wikipedia.org/wiki/Hame%C3%A7onnage").unwrap();
        assert!(verdict_of(&fine).starts_with("Rien d'anormal"), "{}", verdict_of(&fine));
        assert!(fine.grid.is_none());
        let one = run("link", "http://exemple.fr/").unwrap();
        assert!(verdict_of(&one).starts_with("À VÉRIFIER"));
        let two = run("link", "http://offre.exemple.top/").unwrap();
        assert!(verdict_of(&two).starts_with("SUSPECT"));
    }

    #[test]
    fn emails_show_the_path_and_the_findings() {
        let headers = "Received: from unknown ([185.220.101.7]) by mx.free.fr with SMTP; Thu, 24 Dec 2026 09:00:00 +0000\n\
            Authentication-Results: mx.free.fr; spf=fail; dkim=none; dmarc=fail\n\
            From: \"PayPal\" <alerte@gmail.com>\nSubject: Compte limité\nDate: Thu, 24 Dec 2026 09:00:00 +0000\nMessage-ID: <1@x>\n";
        let out = run("email", headers).unwrap();
        assert!(verdict_of(&out).starts_with("TRÈS SUSPECT"));
        assert!(out.text.contains("1. unknown [185.220.101.7] → mx.free.fr"), "{}", out.text);
        assert!(out.table.iter().any(|e| e.label == "Objet" && e.value == "Compte limité"));
    }

    #[test]
    fn bad_input_is_explained() {
        assert!(run("link", "   ").is_err());
        assert!(run("link", "javascript:alert(1)").is_err());
        let err = run("email", "bonjour").unwrap_err().to_string();
        assert!(err.contains("en-têtes"), "{err}");
    }
}
