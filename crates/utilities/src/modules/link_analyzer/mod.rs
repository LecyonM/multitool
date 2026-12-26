//! « Analyseur de liens et de courriels » : repère les signes d'hameçonnage (phishing) dans l'écriture d'un lien ou dans les
//! en-têtes d'un message. Le lien n'est jamais visité et rien n'est envoyé : tout se déduit du texte collé. Un résultat « rien
//! d'anormal » ne prouve pas qu'un lien ou un message soit sûr.

mod brands;
mod mail_check;
pub(crate) mod url_check;

use multitool_core::i18n::tr;
use multitool_core::tf;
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
    pub(crate) fn label(self) -> &'static str {
        match self {
            Severity::Info => "Info",
            Severity::Attention => tr("Attention", "Warning"),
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

fn modes() -> [(&'static str, &'static str); 2] {
    [("link", tr("Un lien (adresse web)", "A link (web address)")), ("email", tr("Les en-têtes d'un courriel", "The headers of an email"))]
}

impl Utility for LinkAnalyzer {
    fn info(&self) -> UtilityInfo {
        UtilityInfo::new(
            "link_analyzer",
            tr("Analyseur de liens et de courriels", "Link and email analyser"),
            tr("Repère les signes d'hameçonnage dans un lien (adresse déguisée, nom qui imite une marque, alphabets mélangés) ou dans les en-têtes d'un courriel (expéditeur, SPF/DKIM/DMARC, chemin). Le lien n'est pas visité.", "Spots phishing signs in a link (disguised address, name imitating a brand, mixed alphabets) or in the headers of an email (sender, SPF/DKIM/DMARC, path). The link is not visited."),
            "Sécurité",
        )
        .order(70)
    }

    fn fields(&self) -> Vec<Field> {
        vec![
            Field::select("mode", tr("Que voulez-vous analyser ?", "What do you want to analyse?"), &modes()),
            Field::textarea("text", tr("Le lien, ou les en-têtes complets du courriel (« Afficher l'original » dans la messagerie)", "The link, or the full headers of the email (“Show original” in the mail client)"))
                .placeholder(tr("https://exemple.fr/…   ou   Received: from …\nFrom: …\nSubject: …", "https://example.com/…   or   Received: from …\nFrom: …\nSubject: …")),
        ]
    }

    fn run(&self, input: &Input) -> Result<Output, UtilityError> {
        let text = input.string("text");
        if text.trim().is_empty() {
            return Err(UtilityError::InvalidInput(tr("Collez le lien ou les en-têtes à analyser.", "Paste the link or headers to analyse.").into()));
        }
        match input.string("mode").as_str() {
            "email" => {
                let report = mail_check::analyze(&text).map_err(UtilityError::InvalidInput)?;
                let path = hops_text(&report.hops);
                Ok(assemble(report.rows, report.findings, path, tr("ce message", "this message")))
            }
            _ => {
                let report = url_check::analyze(&text).map_err(UtilityError::InvalidInput)?;
                Ok(assemble(report.rows, report.findings, String::new(), tr("ce lien", "this link")))
            }
        }
    }
}

/// Verdict en une phrase selon les constats.
pub(crate) fn verdict(findings: &[Finding], subject: &str) -> String {
    let danger = findings.iter().filter(|f| f.severity == Severity::Danger).count();
    let attention = findings.iter().filter(|f| f.severity == Severity::Attention).count();
    if danger > 0 {
        tf!("TRÈS SUSPECT : {danger} signal(aux) grave(s) sur {subject}. Ne cliquez pas, ne répondez pas, ne saisissez rien.", "VERY SUSPICIOUS: {danger} serious signal(s) on {subject}. Do not click, do not reply, do not enter anything.")
    } else if attention >= 2 {
        tf!("SUSPECT : {attention} signaux d'alerte sur {subject}. Vérifiez par un autre moyen (site officiel saisi à la main, appel) avant d'agir.", "SUSPICIOUS: {attention} warning signs on {subject}. Check by another means (official site typed by hand, phone call) before acting.")
    } else if attention == 1 {
        tf!("À VÉRIFIER : un signal d'alerte sur {subject}.", "TO CHECK: one warning sign on {subject}.")
    } else {
        tf!("Rien d'anormal repéré sur {subject}. Cela ne prouve pas qu'il soit sûr : cette analyse ne regarde que l'écriture, pas le contenu.", "Nothing abnormal spotted on {subject}. That does not prove it is safe: this analysis only looks at the writing, not the content.")
    }
}

/// Chemin du message, une ligne par relais.
fn hops_text(hops: &[Vec<String>]) -> String {
    if hops.is_empty() {
        return String::new();
    }
    let mut text = String::from(tr("Chemin du message (du premier relais à la boîte du destinataire) :\n", "Message path (from the first relay to the recipient's mailbox):\n"));
    for hop in hops {
        let ip = if hop[2].is_empty() { String::new() } else { format!(" [{}]", hop[2]) };
        let date = if hop[4].is_empty() { String::new() } else { tf!(" le {}", " on {}", hop[4]) };
        text.push_str(&format!("  {}. {}{} → {}{}\n", hop[0], hop[1], ip, hop[3], date));
    }
    text
}

/// Assemble le résultat : verdict, lignes d'information, constats triés du plus grave au moins grave et texte complémentaire.
fn assemble(rows: Vec<(String, String)>, mut findings: Vec<Finding>, extra: String, subject: &str) -> Output {
    findings.sort_by_key(|f| std::cmp::Reverse(f.severity));
    let mut table = vec![(tr("Verdict", "Verdict").to_string(), verdict(&findings, subject))];
    table.extend(rows);
    let mut output = Output::table(table);
    if !findings.is_empty() {
        let mut grid = Grid::new(&[tr("Gravité", "Severity"), tr("Constat", "Finding")]);
        for f in &findings {
            grid.push(vec![f.severity.label().to_string(), f.text.clone()]);
        }
        output = output.with_grid(grid);
    }
    let mut text = extra;
    if !text.is_empty() {
        text.push('\n');
    }
    text.push_str(tr("Rien n'a été envoyé ni visité. Pour suivre les redirections d'un lien, utilisez l'outil « En-têtes HTTP » ; pour vérifier un mot de passe saisi sur un site douteux, l'outil « Mot de passe compromis ».", "Nothing was sent or visited. To follow a link's redirects, use the “HTTP headers and security” tool; to check a password entered on a doubtful site, use the “Compromised password” tool."));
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

    #[test]
    fn english_verdicts_levels_and_columns() {
        use multitool_core::i18n::{with_lang, Lang};
        let run = |mode: &str, text: &str| with_lang(Lang::En, || LinkAnalyzer.run(&Input::new().with("mode", mode).with("text", text)).unwrap());
        let out = run("link", "https://paypa1.com/login");
        assert!(out.table[0].value.starts_with("VERY SUSPICIOUS:") && out.table[0].value.contains("on this link"), "{}", out.table[0].value);
        let grid = out.grid.unwrap();
        assert_eq!(grid.columns, ["Severity", "Finding"]);
        assert!(grid.rows.iter().any(|r| r[0] == "DANGER"));
        assert!(out.text.starts_with("Nothing was sent or visited"), "{}", out.text);
        let clean = run("link", "https://www.wikipedia.org/wiki/Rust");
        assert!(clean.table[0].value.starts_with("Nothing abnormal spotted on this link"), "{}", clean.table[0].value);
        let err = with_lang(Lang::En, || LinkAnalyzer.run(&Input::new().with("mode", "link").with("text", " ")));
        assert!(matches!(err, Err(UtilityError::InvalidInput(m)) if m.starts_with("Paste the link")));
        let fields = with_lang(Lang::En, || LinkAnalyzer.fields());
        assert_eq!(fields[0].label, "What do you want to analyse?");
    }
}
