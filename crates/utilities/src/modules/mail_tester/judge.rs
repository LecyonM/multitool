//! Jugement des constats : un verdict et une explication en français par contrôle, sans aucun accès réseau
//! (tout ce qui est lu sur le réseau arrive en paramètre, ce qui rend chaque règle testable seule).

use std::net::IpAddr;

use super::smtp::{Ehlo, Mode, Probe, Tls};
use crate::modules::tls_cert;

use multitool_core::i18n::tr;
use multitool_core::tf;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Good,
    Improve,
    Problem,
    /// Simple information : ne compte pas dans le score.
    Info,
}

impl Verdict {
    pub fn label(self) -> &'static str {
        match self {
            Verdict::Good => tr("Bon", "Good"),
            Verdict::Improve => tr("À améliorer", "To improve"),
            Verdict::Problem => tr("Problème", "Problem"),
            Verdict::Info => tr("Info", "Info"),
        }
    }

    /// Points du score : 2 pour un bon résultat, 1 à améliorer, 0 en cas de problème ; `None` pour une information.
    pub fn points(self) -> Option<u32> {
        match self {
            Verdict::Good => Some(2),
            Verdict::Improve => Some(1),
            Verdict::Problem => Some(0),
            Verdict::Info => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Check {
    pub name: String,
    pub verdict: Verdict,
    pub detail: String,
}

impl Check {
    pub fn new(name: &str, verdict: Verdict, detail: impl Into<String>) -> Self {
        Self { name: name.to_string(), verdict, detail: detail.into() }
    }

    /// Reprend la note (2, 1 ou 0) et l'explication d'un des contrôles DNS de `dns_lookup`.
    pub fn from_score(name: &str, (score, detail): (u8, String)) -> Self {
        let verdict = match score {
            2 => Verdict::Good,
            1 => Verdict::Improve,
            _ => Verdict::Problem,
        };
        Self::new(name, verdict, detail)
    }
}

/// Score en pourcentage et nombre de constats par verdict (bons, à améliorer, problèmes).
pub fn score(checks: &[Check]) -> (u32, [usize; 3]) {
    let mut counts = [0; 3];
    let (mut points, mut total) = (0, 0);
    for check in checks {
        let Some(p) = check.verdict.points() else { continue };
        points += p;
        total += 2;
        counts[match check.verdict {
            Verdict::Good => 0,
            Verdict::Improve => 1,
            _ => 2,
        }] += 1;
    }
    (points * 100 / total.max(1), counts)
}

fn shorten(text: &str, max: usize) -> String {
    let text = text.trim();
    if text.chars().count() <= max {
        return text.to_string();
    }
    let cut: String = text.chars().take(max).collect();
    format!("{}…", cut.trim_end())
}

/// Taille en octets annoncée par `SIZE` : « 35 Mo », « 512 Ko », ou « sans limite » pour 0.
fn size_text(bytes: u64) -> String {
    match bytes {
        0 => tr("sans limite annoncée", "no announced limit").to_string(),
        b if b >= 1024 * 1024 => tf!("{} Mo", "{} MB", b / (1024 * 1024)),
        b => tf!("{} Ko", "{} KB", (b / 1024).max(1)),
    }
}

/// Logiciels de messagerie courants dont la bannière trahit parfois la version.
const SOFTWARE: &[&str] = &["postfix", "exim", "sendmail", "exchange", "microsoft esmtp", "qmail", "courier", "opensmtpd", "haraka", "zimbra", "dovecot", "lotus", "domino"];

/// Vrai si le texte nomme un logiciel de messagerie **et** un numéro de version (« Exim 4.96 », « Version: 10.0.14393 »).
fn leaks_version(text: &str) -> bool {
    let lower = text.to_lowercase();
    let has_version = lower.split(|c: char| !(c.is_ascii_digit() || c == '.')).any(|word| word.matches('.').count() >= 1 && word.chars().next().is_some_and(|c| c.is_ascii_digit()) && word.chars().last().is_some_and(|c| c.is_ascii_digit()));
    has_version && SOFTWARE.iter().any(|name| lower.contains(name))
}

/// Contrôles d'un serveur d'après le dialogue SMTP. `port` sert à nuancer (le port 25 tolère un certificat non vérifié, pas les ports d'envoi).
pub fn judge_server(probe: &Probe, mode: Mode, port: u16, now: i64) -> Vec<Check> {
    let mut out = Vec::new();
    let ms = probe.connect.as_millis();
    out.push(Check::new(
        tr("Connexion", "Connection"),
        if ms < 1500 { Verdict::Good } else { Verdict::Improve },
        tf!("{} répond en {ms} ms{}", "{} answers in {ms} ms{}", probe.address, if ms < 1500 { "" } else { tr(" : c'est lent", ": that is slow") }),
    ));

    match &probe.banner {
        Some(banner) if banner.code == 220 => {
            let text = banner.text();
            let leak = leaks_version(&text);
            out.push(Check::new(
                tr("Bannière d'accueil", "Greeting banner"),
                if leak { Verdict::Improve } else { Verdict::Good },
                tf!("« {} »{}", "“{}”{}", shorten(&text, 90), if leak { tr(" : elle annonce le logiciel et sa version, ce qui aide ceux qui cherchent une faille connue ; mieux vaut la raccourcir", ": it announces the software and its version, which helps those looking for a known flaw; better to shorten it") } else { "" }),
            ));
        }
        Some(banner) => out.push(Check::new(tr("Bannière d'accueil", "Greeting banner"), Verdict::Problem, tf!("le serveur répond {} {} au lieu de 220", "the server answers {} {} instead of 220", banner.code, shorten(&banner.text(), 90)))),
        None => {}
    }
    if let Some(why) = &probe.stopped {
        out.push(Check::new(tr("Dialogue SMTP", "SMTP dialogue"), Verdict::Problem, tf!("interrompu : {why}", "interrupted: {why}")));
    }

    match (&probe.tls, mode) {
        (Some(Tls::Done(found)), _) => {
            out.push(Check::new(
                tr("Chiffrement", "Encryption"),
                Verdict::Good,
                if mode == Mode::Implicit { tr("TLS dès la connexion : tout le dialogue est chiffré", "TLS from the start of the connection: the whole dialogue is encrypted").to_string() } else { tr("STARTTLS proposé et négocié : le courrier est chiffré en transit", "STARTTLS offered and negotiated: mail is encrypted in transit").to_string() },
            ));
            let (verdict, note) = match found.version.as_str() {
                "TLS 1.3" => (Verdict::Good, tr("version actuelle", "current version")),
                "TLS 1.2" => (Verdict::Good, tr("acceptable ; TLS 1.3 est plus récent", "acceptable; TLS 1.3 is more recent")),
                _ => (Verdict::Improve, tr("version ancienne", "old version")),
            };
            out.push(Check::new(tr("Version de TLS", "TLS version"), verdict, tf!("{} ({note}), suite {}", "{} ({note}), cipher suite {}", found.version, found.cipher)));
            out.extend(certificate_checks(found, port, now));
        }
        (Some(Tls::Refused(why)), _) => out.push(Check::new(tr("Chiffrement", "Encryption"), Verdict::Problem, tf!("STARTTLS est annoncé mais refusé : {why}. Le courrier passe en clair.", "STARTTLS is announced but refused: {why}. Mail goes through in clear text."))),
        (Some(Tls::Failed(why)), _) => out.push(Check::new(tr("Chiffrement", "Encryption"), Verdict::Problem, tf!("la négociation TLS échoue : {why}", "the TLS negotiation fails: {why}"))),
        (None, Mode::Starttls) if probe.ehlo.is_some() => out.push(Check::new(
            tr("Chiffrement", "Encryption"),
            Verdict::Problem,
            tr("STARTTLS n'est pas proposé : le courrier (et, sur un port d'envoi, les mots de passe) passe en clair avec ce serveur", "STARTTLS is not offered: mail (and, on a submission port, passwords) goes through in clear text with this server"),
        )),
        (None, _) => {}
    }

    out.extend(auth_check(probe, mode, port));
    out.extend(capability_checks(probe.ehlo_tls.as_ref().or(probe.ehlo.as_ref())));
    out
}

/// Certificat présenté : confiance (racines, nom, dates) puis échéance.
fn certificate_checks(found: &tls_cert::Found, port: u16, now: i64) -> Vec<Check> {
    let Some(der) = found.chain.first() else { return Vec::new() };
    let info = match tls_cert::parse_cert(der) {
        Ok(info) => info,
        Err(e) => return vec![Check::new(tr("Certificat", "Certificate"), Verdict::Improve, tf!("illisible : {e}", "unreadable: {e}"))],
    };
    let shown: Vec<&str> = info.names.iter().take(4).map(String::as_str).collect();
    let names = if shown.is_empty() { info.subject.clone() } else { shown.join(", ") };
    let mut out = Vec::new();
    match &found.trust_error {
        None => out.push(Check::new(tr("Certificat", "Certificate"), Verdict::Good, tf!("de confiance, pour {names} (émis par {})", "trusted, for {names} (issued by {})", info.issuer))),
        Some(error) => {
            let why = tls_cert::explain_trust(error);
            if port == 25 {
                out.push(Check::new(
                    tr("Certificat", "Certificate"),
                    Verdict::Improve,
                    tf!("{why} Pour {names}. Entre serveurs, le port 25 tolère souvent un certificat non vérifié, mais ceux qui appliquent MTA-STS ou DANE refuseront de livrer.", "{why} For {names}. Between servers, port 25 often tolerates an unverified certificate, but those that enforce MTA-STS or DANE will refuse to deliver."),
                ));
            } else {
                out.push(Check::new(tr("Certificat", "Certificate"), Verdict::Problem, tf!("{why} Pour {names}. Les logiciels de messagerie des utilisateurs signaleront une erreur ou refuseront de se connecter.", "{why} For {names}. Users' mail clients will report an error or refuse to connect.")));
            }
        }
    }
    let days = tls_cert::days_left(info.not_after, now);
    let verdict = match days {
        d if d <= 14 => Verdict::Problem,
        d if d <= 30 => Verdict::Improve,
        _ => Verdict::Good,
    };
    out.push(Check::new(tr("Échéance du certificat", "Certificate expiry"), verdict, tf!("{} (au {})", "{} (on {})", tls_cert::expiry_text(days), tls_cert::date(info.not_after))));
    out
}

/// Authentification (AUTH) : doit n'être proposée qu'une fois la connexion chiffrée.
fn auth_check(probe: &Probe, mode: Mode, port: u16) -> Option<Check> {
    let mechanisms = |ehlo: &Option<Ehlo>| ehlo.as_ref().and_then(|e| e.extension("AUTH")).map(|m| m.join(", "));
    let before = mechanisms(&probe.ehlo);
    let after = mechanisms(&probe.ehlo_tls);
    let clear_text = |list: &str| list.split(", ").any(|m| matches!(m, "PLAIN" | "LOGIN"));
    match (mode, before, after) {
        (Mode::Starttls, Some(list), _) if clear_text(&list) => Some(Check::new(
            tr("Authentification (AUTH)", "Authentication (AUTH)"),
            Verdict::Improve,
            tf!("proposée avant le chiffrement ({list}) : un logiciel qui n'exige pas STARTTLS enverrait son mot de passe en clair. Ne l'annoncer qu'après STARTTLS.", "offered before encryption ({list}): software that does not require STARTTLS would send its password in clear text. Only announce it after STARTTLS."),
        )),
        (Mode::Starttls, Some(list), _) => Some(Check::new(tr("Authentification (AUTH)", "Authentication (AUTH)"), Verdict::Info, tf!("proposée avant le chiffrement ({list}), mais sans mot de passe en clair", "offered before encryption ({list}), but without clear-text passwords"))),
        (_, None, Some(list)) => Some(Check::new(tr("Authentification (AUTH)", "Authentication (AUTH)"), Verdict::Good, tf!("proposée seulement dans la connexion chiffrée ({list})", "offered only inside the encrypted connection ({list})"))),
        (_, None, None) if port == 25 => None,
        (_, None, None) => Some(Check::new(tr("Authentification (AUTH)", "Authentication (AUTH)"), Verdict::Info, tr("aucune authentification annoncée : ce serveur ne sert pas à envoyer le courrier de vos utilisateurs", "no authentication announced: this server is not used to send your users' mail"))),
        (Mode::Implicit, Some(_), _) => None,
    }
}

/// Taille maximale d'un message et extensions annoncées, à titre d'information.
fn capability_checks(ehlo: Option<&Ehlo>) -> Vec<Check> {
    let Some(ehlo) = ehlo else { return Vec::new() };
    let mut out = Vec::new();
    if let Some(size) = ehlo.extension("SIZE").and_then(|p| p.first().and_then(|n| n.parse::<u64>().ok())) {
        out.push(Check::new(tr("Taille maximale d'un message", "Maximum message size"), Verdict::Info, size_text(size)));
    }
    let others: Vec<String> = ehlo
        .extensions
        .iter()
        .filter_map(|line| line.split([' ', '=']).next())
        .filter(|word| !matches!(*word, "SIZE" | "STARTTLS" | "AUTH" | ""))
        .map(str::to_string)
        .collect();
    if !others.is_empty() {
        out.push(Check::new(tr("Extensions annoncées", "Announced extensions"), Verdict::Info, others.join(", ")));
    }
    out
}

/// DNS inverse : la plupart des serveurs de réception refusent le courrier d'une adresse sans nom. `names` : noms trouvés ;
/// `confirmed` : l'un d'eux redonne bien l'adresse (contrôle « aller-retour »).
pub fn judge_reverse(ip: IpAddr, names: &[String], confirmed: bool) -> Check {
    let local = match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private() || v4.is_link_local(),
        IpAddr::V6(v6) => v6.is_loopback() || (v6.segments()[0] & 0xfe00) == 0xfc00,
    };
    if local {
        return Check::new(tr("DNS inverse (PTR)", "Reverse DNS (PTR)"), Verdict::Info, tf!("{ip} est une adresse locale : non testé", "{ip} is a local address: not tested"));
    }
    match (names.first(), confirmed) {
        (None, _) => Check::new(tr("DNS inverse (PTR)", "Reverse DNS (PTR)"), Verdict::Problem, tf!("aucun nom pour {ip} : de nombreux serveurs refusent le courrier venant d'une adresse sans DNS inverse", "no name for {ip}: many servers refuse mail coming from an address without reverse DNS")),
        (Some(name), true) => Check::new(tr("DNS inverse (PTR)", "Reverse DNS (PTR)"), Verdict::Good, tf!("{ip} se nomme {name}, et ce nom redonne bien la même adresse", "{ip} is named {name}, and that name does resolve back to the same address")),
        (Some(name), false) => Check::new(tr("DNS inverse (PTR)", "Reverse DNS (PTR)"), Verdict::Improve, tf!("{ip} se nomme {name}, mais ce nom ne redonne pas la même adresse : le contrôle aller-retour échoue", "{ip} is named {name}, but that name does not resolve back to the same address: the round-trip check fails")),
    }
}

/// Politique MTA-STS lue sur `https://mta-sts.<domaine>/.well-known/mta-sts.txt`.
#[derive(Debug, PartialEq, Eq)]
pub struct StsPolicy {
    pub mode: String,
    pub mx: Vec<String>,
    pub max_age: u64,
}

pub fn parse_sts_policy(text: &str) -> Result<StsPolicy, String> {
    let (mut version, mut mode, mut max_age) = (None, None, None);
    let mut mx = Vec::new();
    for line in text.lines() {
        let Some((key, value)) = line.split_once(':') else { continue };
        let value = value.trim();
        match key.trim().to_ascii_lowercase().as_str() {
            "version" => version = Some(value.to_string()),
            "mode" => mode = Some(value.to_ascii_lowercase()),
            "mx" => mx.push(value.to_ascii_lowercase()),
            "max_age" => max_age = value.parse::<u64>().ok(),
            _ => {}
        }
    }
    if version.as_deref() != Some("STSv1") {
        return Err(tr("la ligne « version: STSv1 » manque", "the “version: STSv1” line is missing").into());
    }
    let mode = mode.filter(|m| matches!(m.as_str(), "enforce" | "testing" | "none")).ok_or(tr("le « mode » doit être enforce, testing ou none", "the “mode” must be enforce, testing or none"))?;
    let max_age = max_age.ok_or(tr("« max_age » manque ou n'est pas un nombre", "“max_age” is missing or is not a number"))?;
    if mx.is_empty() && mode != "none" {
        return Err(tr("aucune ligne « mx: » : la politique ne désigne aucun serveur", "no “mx:” line: the policy designates no server").into());
    }
    Ok(StsPolicy { mode, mx, max_age })
}

/// `*.exemple.fr` couvre `mx1.exemple.fr` (un seul niveau) mais pas `exemple.fr` ; sans étoile, le nom doit être identique.
pub fn sts_matches(pattern: &str, host: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    let pattern = pattern.trim_end_matches('.');
    match pattern.strip_prefix("*.") {
        Some(rest) => host.strip_suffix(&format!(".{rest}")).is_some_and(|left| !left.is_empty() && !left.contains('.')),
        None => host == pattern,
    }
}

/// Jugement de MTA-STS : enregistrement TXT `_mta-sts` et politique téléchargée (`None` : non cherchée car pas d'enregistrement).
pub fn judge_mta_sts(txt: &[String], policy: Option<Result<String, String>>, mx_hosts: &[String]) -> Check {
    let name: &str = tr("MTA-STS (chiffrement exigé)", "MTA-STS (encryption required)");
    if !txt.iter().any(|t| t.trim().to_ascii_lowercase().starts_with("v=stsv1")) {
        return Check::new(name, Verdict::Improve, tr("absent : sans MTA-STS, quelqu'un qui détourne le trafic peut forcer l'envoi en clair vers ce domaine (facultatif, mais recommandé)", "absent: without MTA-STS, someone who hijacks the traffic can force clear-text delivery to this domain (optional, but recommended)"));
    }
    let parsed = match policy {
        None => return Check::new(name, Verdict::Improve, tr("enregistrement présent, politique non vérifiée", "record present, policy not checked")),
        Some(Err(e)) => return Check::new(name, Verdict::Problem, tf!("l'enregistrement _mta-sts existe mais la politique est introuvable : {e}", "the _mta-sts record exists but the policy cannot be found: {e}")),
        Some(Ok(text)) => match parse_sts_policy(&text) {
            Ok(p) => p,
            Err(e) => return Check::new(name, Verdict::Problem, tf!("politique illisible : {e}", "unreadable policy: {e}")),
        },
    };
    let uncovered: Vec<&str> = mx_hosts.iter().map(String::as_str).filter(|host| !parsed.mx.iter().any(|p| sts_matches(p, host))).collect();
    if !uncovered.is_empty() {
        let verdict = if parsed.mode == "enforce" { Verdict::Problem } else { Verdict::Improve };
        return Check::new(name, verdict, tf!("mode {} : ces serveurs MX ne figurent pas dans la politique : {}. En mode enforce, les expéditeurs refuseraient de leur livrer du courrier.", "mode {}: these MX servers are not in the policy: {}. In enforce mode, senders would refuse to deliver mail to them.", parsed.mode, uncovered.join(", ")));
    }
    let days = parsed.max_age / 86_400;
    match parsed.mode.as_str() {
        "enforce" if days < 1 => Check::new(name, Verdict::Improve, tf!("mode enforce, mais max_age n'est que de {} s : visez au moins un jour (idéalement plusieurs semaines)", "enforce mode, but max_age is only {} s: aim for at least one day (ideally several weeks)", parsed.max_age)),
        "enforce" => Check::new(name, Verdict::Good, tf!("mode enforce, {} serveur(s) couverts, mémorisée {days} jour(s)", "enforce mode, {} server(s) covered, remembered for {days} day(s)", parsed.mx.len())),
        "testing" => Check::new(name, Verdict::Improve, tr("mode testing : sert à observer sans rien bloquer ; passez à enforce quand les rapports TLS-RPT sont propres", "testing mode: used to observe without blocking anything; switch to enforce once the TLS-RPT reports are clean")),
        _ => Check::new(name, Verdict::Improve, tr("mode none : la politique est désactivée", "none mode: the policy is disabled")),
    }
}

/// Jugement de TLS-RPT : enregistrement TXT `_smtp._tls` avec une adresse de rapports (`rua`).
pub fn judge_tls_rpt(txt: &[String], has_sts: bool) -> Check {
    let name: &str = tr("TLS-RPT (rapports de chiffrement)", "TLS-RPT (encryption reports)");
    let record = txt.iter().find(|t| t.trim().to_ascii_lowercase().starts_with("v=tlsrptv1"));
    match record {
        Some(text) => {
            let rua = text.split(';').filter_map(|p| p.split_once('=')).find(|(k, _)| k.trim().eq_ignore_ascii_case("rua")).map(|(_, v)| v.trim().to_string());
            match rua {
                Some(rua) if !rua.is_empty() => Check::new(name, Verdict::Good, tf!("rapports envoyés à {rua}", "reports sent to {rua}")),
                _ => Check::new(name, Verdict::Improve, tr("enregistrement présent mais sans adresse de rapports (rua=)", "record present but without a report address (rua=)")),
            }
        }
        None if has_sts => Check::new(name, Verdict::Improve, tr("absent : avec MTA-STS, vous ne sauriez pas quand un expéditeur n'arrive pas à chiffrer vers vous", "absent: with MTA-STS, you would not know when a sender fails to encrypt to you")),
        None => Check::new(name, Verdict::Info, tr("absent (facultatif ; utile avec MTA-STS)", "absent (optional; useful with MTA-STS)")),
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::time::Duration;

    use super::super::smtp::Reply;
    use super::*;

    fn ehlo(lines: &[&str]) -> Ehlo {
        Ehlo { greeting: "mx".into(), extensions: lines.iter().map(|l| l.to_string()).collect() }
    }

    fn probe_with(banner: &str, ehlo_plain: Option<Ehlo>, tls: Option<Tls>, ehlo_tls: Option<Ehlo>) -> Probe {
        Probe {
            address: "192.0.2.10:25".parse::<SocketAddr>().unwrap(),
            connect: Duration::from_millis(40),
            banner: Some(Reply { code: 220, lines: vec![banner.into()] }),
            banner_after: Duration::from_millis(10),
            ehlo: ehlo_plain,
            tls,
            ehlo_tls,
            stopped: None,
        }
    }

    fn find<'a>(checks: &'a [Check], name: &str) -> &'a Check {
        checks.iter().find(|c| c.name == name).unwrap_or_else(|| panic!("pas de contrôle « {name} » dans {checks:?}"))
    }

    #[test]
    fn score_counts_only_real_verdicts() {
        let checks = vec![
            Check::new("a", Verdict::Good, ""),
            Check::new("b", Verdict::Improve, ""),
            Check::new("c", Verdict::Problem, ""),
            Check::new("d", Verdict::Info, "ne compte pas"),
        ];
        assert_eq!(score(&checks), (50, [1, 1, 1]));
        assert_eq!(score(&[]), (0, [0, 0, 0]));
        assert_eq!(score(&[Check::new("a", Verdict::Good, "")]).0, 100);
    }

    #[test]
    fn a_banner_giving_software_and_version_is_flagged() {
        assert!(leaks_version("mx.exemple.fr ESMTP Exim 4.96 Tue, 1 Jan 2030"));
        assert!(leaks_version("Microsoft ESMTP MAIL Service, Version: 10.0.14393.4467 ready"));
        assert!(!leaks_version("mx.exemple.fr ESMTP ready"));
        assert!(!leaks_version("mx1.exemple.fr ESMTP Postfix"), "le nom seul ne dit pas la version");
        assert!(!leaks_version("mail2.example.com 1.2.3.4 hello"), "un nombre sans logiciel connu ne compte pas");
    }

    #[test]
    fn a_plain_server_without_starttls_is_a_problem() {
        let probe = probe_with("mx.test ESMTP", Some(ehlo(&["PIPELINING", "SIZE 10485760"])), None, None);
        let checks = judge_server(&probe, Mode::Starttls, 25, 0);
        assert_eq!(find(&checks, "Chiffrement").verdict, Verdict::Problem);
        assert!(find(&checks, "Chiffrement").detail.contains("STARTTLS n'est pas proposé"));
        assert_eq!(find(&checks, "Taille maximale d'un message").detail, "10 Mo");
        assert_eq!(find(&checks, "Extensions annoncées").detail, "PIPELINING");
        assert_eq!(find(&checks, "Bannière d'accueil").verdict, Verdict::Good);
    }

    #[test]
    fn refused_and_failed_tls_are_problems_with_the_reason() {
        let refused = probe_with("mx", Some(ehlo(&["STARTTLS"])), Some(Tls::Refused("454 TLS not available".into())), None);
        let c = judge_server(&refused, Mode::Starttls, 25, 0);
        assert!(find(&c, "Chiffrement").detail.contains("454 TLS not available"));
        let failed = probe_with("mx", Some(ehlo(&["STARTTLS"])), Some(Tls::Failed("échange TLS impossible".into())), None);
        let c = judge_server(&failed, Mode::Starttls, 587, 0);
        assert_eq!(find(&c, "Chiffrement").verdict, Verdict::Problem);
    }

    #[test]
    fn auth_is_judged_before_and_after_encryption() {
        let early = probe_with("mx", Some(ehlo(&["STARTTLS", "AUTH PLAIN LOGIN"])), None, None);
        let c = auth_check(&early, Mode::Starttls, 587).unwrap();
        assert_eq!(c.verdict, Verdict::Improve);
        assert!(c.detail.contains("PLAIN, LOGIN"));

        let late = probe_with("mx", Some(ehlo(&["STARTTLS"])), None, Some(ehlo(&["AUTH PLAIN LOGIN"])));
        assert_eq!(auth_check(&late, Mode::Starttls, 587).unwrap().verdict, Verdict::Good);

        let scram = probe_with("mx", Some(ehlo(&["AUTH SCRAM-SHA-256"])), None, None);
        assert_eq!(auth_check(&scram, Mode::Starttls, 587).unwrap().verdict, Verdict::Info, "SCRAM n'expose pas le mot de passe");

        let none = probe_with("mx", Some(ehlo(&["STARTTLS"])), None, Some(ehlo(&["8BITMIME"])));
        assert!(auth_check(&none, Mode::Starttls, 25).is_none(), "sur le port 25, l'absence d'AUTH est normale");
        assert_eq!(auth_check(&none, Mode::Starttls, 587).unwrap().verdict, Verdict::Info);

        let implicit = probe_with("mx", None, None, Some(ehlo(&["AUTH LOGIN"])));
        assert_eq!(auth_check(&implicit, Mode::Implicit, 465).unwrap().verdict, Verdict::Good);
    }

    fn found(year: i32, trust_error: Option<&str>) -> tls_cert::Found {
        let (der, _) = super::super::smtp::testing::certificate(&["mx.exemple.fr".to_string(), "mail.exemple.fr".to_string()], year);
        tls_cert::Found { chain: vec![der], trust_error: trust_error.map(str::to_string), version: "TLS 1.3".into(), cipher: "TLS13_AES_256_GCM_SHA384".into() }
    }

    /// 1er janvier 2030 à minuit (UTC), en secondes.
    const NOW: i64 = 1_893_456_000;

    #[test]
    fn certificates_are_judged_by_trust_port_and_expiry() {
        // de confiance et valable longtemps
        let ok = certificate_checks(&found(2090, None), 587, NOW);
        assert_eq!(ok[0].verdict, Verdict::Good);
        assert!(ok[0].detail.contains("mx.exemple.fr") && ok[0].detail.contains("mail.exemple.fr"), "{}", ok[0].detail);
        assert_eq!(ok[1].name, "Échéance du certificat");
        assert_eq!(ok[1].verdict, Verdict::Good);
        // non vérifié : toléré (à améliorer) sur le 25, problème sur un port d'envoi
        let untrusted = found(2090, Some("invalid peer certificate: UnknownIssuer"));
        let on_25 = certificate_checks(&untrusted, 25, NOW);
        assert_eq!(on_25[0].verdict, Verdict::Improve);
        assert!(on_25[0].detail.contains("MTA-STS"), "{}", on_25[0].detail);
        for port in [587, 465, 2525] {
            assert_eq!(certificate_checks(&untrusted, port, NOW)[0].verdict, Verdict::Problem, "{port}");
        }
        // échéance : expiré, imminent, bientôt, loin
        assert_eq!(certificate_checks(&found(2029, None), 25, NOW)[1].verdict, Verdict::Problem);
        assert!(certificate_checks(&found(2029, None), 25, NOW)[1].detail.contains("expiré"));
        let soon = |days: i64| {
            let mut f = found(2090, None);
            let info = tls_cert::parse_cert(&f.chain[0]).unwrap();
            f.chain = vec![f.chain.remove(0)];
            certificate_checks(&f, 25, info.not_after - days * 86_400)[1].verdict
        };
        assert_eq!(soon(10), Verdict::Problem);
        assert_eq!(soon(25), Verdict::Improve);
        assert_eq!(soon(90), Verdict::Good);
        // chaîne illisible
        let garbage = tls_cert::Found { chain: vec![vec![1, 2, 3]], trust_error: None, version: "TLS 1.2".into(), cipher: String::new() };
        assert_eq!(certificate_checks(&garbage, 25, NOW)[0].verdict, Verdict::Improve);
    }

    #[test]
    fn tls_versions_are_judged() {
        let mut probe = probe_with("mx", Some(ehlo(&["STARTTLS"])), None, None);
        for (version, expected) in [("TLS 1.3", Verdict::Good), ("TLS 1.2", Verdict::Good), ("TLS 1.1", Verdict::Improve)] {
            let mut f = found(2090, None);
            f.version = version.into();
            probe.tls = Some(Tls::Done(f));
            let checks = judge_server(&probe, Mode::Starttls, 25, NOW);
            assert_eq!(find(&checks, "Version de TLS").verdict, expected, "{version}");
            assert_eq!(find(&checks, "Chiffrement").verdict, Verdict::Good);
        }
    }

    #[test]
    fn slow_connections_and_non_220_banners_are_flagged() {
        let mut probe = probe_with("mx", None, None, None);
        probe.connect = Duration::from_millis(2500);
        probe.banner = Some(Reply { code: 554, lines: vec!["no service".into()] });
        probe.stopped = Some("le serveur refuse la session : 554 no service".into());
        let checks = judge_server(&probe, Mode::Starttls, 25, NOW);
        assert_eq!(find(&checks, "Connexion").verdict, Verdict::Improve);
        assert_eq!(find(&checks, "Bannière d'accueil").verdict, Verdict::Problem);
        assert!(find(&checks, "Dialogue SMTP").detail.contains("refuse la session"));
        assert!(checks.iter().all(|c| c.name != "Chiffrement"), "pas de verdict sur le chiffrement quand le dialogue n'a pas eu lieu");
    }

    #[test]
    fn reverse_dns_is_judged_by_presence_and_round_trip() {
        let public: IpAddr = "203.0.113.9".parse().unwrap();
        assert_eq!(judge_reverse(public, &[], false).verdict, Verdict::Problem);
        assert_eq!(judge_reverse(public, &["mx.exemple.fr".into()], true).verdict, Verdict::Good);
        let wrong = judge_reverse(public, &["mx.exemple.fr".into()], false);
        assert_eq!(wrong.verdict, Verdict::Improve);
        assert!(wrong.detail.contains("aller-retour"));
        for local in ["127.0.0.1", "192.168.1.5", "10.0.0.2", "::1", "fd00::1", "169.254.1.1"] {
            assert_eq!(judge_reverse(local.parse().unwrap(), &[], false).verdict, Verdict::Info, "{local}");
        }
    }

    #[test]
    fn sts_policies_are_parsed_strictly() {
        let text = "version: STSv1\nmode: enforce\nmx: mail.exemple.fr\nmx: *.exemple.net\nmax_age: 604800\n";
        assert_eq!(parse_sts_policy(text).unwrap(), StsPolicy { mode: "enforce".into(), mx: vec!["mail.exemple.fr".into(), "*.exemple.net".into()], max_age: 604_800 });
        assert!(parse_sts_policy("mode: enforce\nmx: a\nmax_age: 1").unwrap_err().contains("version"));
        assert!(parse_sts_policy("version: STSv1\nmode: strict\nmx: a\nmax_age: 1").unwrap_err().contains("mode"));
        assert!(parse_sts_policy("version: STSv1\nmode: enforce\nmx: a\nmax_age: beaucoup").unwrap_err().contains("max_age"));
        assert!(parse_sts_policy("version: STSv1\nmode: enforce\nmax_age: 1").unwrap_err().contains("mx"));
        assert!(parse_sts_policy("version: STSv1\nmode: none\nmax_age: 1").is_ok(), "le mode none n'a pas besoin de mx");
        assert!(parse_sts_policy("<html>404</html>").is_err());
    }

    #[test]
    fn sts_wildcards_cover_one_label_only() {
        assert!(sts_matches("*.exemple.fr", "mx1.exemple.fr"));
        assert!(sts_matches("*.exemple.fr", "MX1.Exemple.fr."));
        assert!(!sts_matches("*.exemple.fr", "exemple.fr"));
        assert!(!sts_matches("*.exemple.fr", "a.b.exemple.fr"));
        assert!(sts_matches("mail.exemple.fr", "mail.exemple.fr"));
        assert!(!sts_matches("mail.exemple.fr", "mail2.exemple.fr"));
    }

    #[test]
    fn mta_sts_verdicts() {
        let txt = vec!["v=STSv1; id=20300101T000000".to_string()];
        let hosts = vec!["mail.exemple.fr".to_string()];
        let policy = |mode: &str, mx: &str, age: u64| Some(Ok(format!("version: STSv1\nmode: {mode}\nmx: {mx}\nmax_age: {age}\n")));

        assert_eq!(judge_mta_sts(&[], None, &hosts).verdict, Verdict::Improve);
        assert_eq!(judge_mta_sts(&txt, policy("enforce", "mail.exemple.fr", 2_592_000), &hosts).verdict, Verdict::Good);
        assert_eq!(judge_mta_sts(&txt, policy("testing", "mail.exemple.fr", 2_592_000), &hosts).verdict, Verdict::Improve);
        assert_eq!(judge_mta_sts(&txt, policy("none", "mail.exemple.fr", 2_592_000), &hosts).verdict, Verdict::Improve);
        let short = judge_mta_sts(&txt, policy("enforce", "mail.exemple.fr", 3600), &hosts);
        assert_eq!(short.verdict, Verdict::Improve);
        assert!(short.detail.contains("3600 s"));
        let missing = judge_mta_sts(&txt, policy("enforce", "autre.exemple.fr", 2_592_000), &hosts);
        assert_eq!(missing.verdict, Verdict::Problem);
        assert!(missing.detail.contains("mail.exemple.fr"));
        assert_eq!(judge_mta_sts(&txt, policy("testing", "autre.exemple.fr", 2_592_000), &hosts).verdict, Verdict::Improve, "en testing, rien n'est bloqué");
        let unreachable = judge_mta_sts(&txt, Some(Err("HTTP 404".into())), &hosts);
        assert_eq!(unreachable.verdict, Verdict::Problem);
        assert!(unreachable.detail.contains("HTTP 404"));
        assert_eq!(judge_mta_sts(&txt, Some(Ok("n'importe quoi".into())), &hosts).verdict, Verdict::Problem);
    }

    #[test]
    fn tls_rpt_verdicts() {
        let good = vec!["v=TLSRPTv1; rua=mailto:tls@exemple.fr".to_string()];
        let c = judge_tls_rpt(&good, true);
        assert_eq!(c.verdict, Verdict::Good);
        assert!(c.detail.contains("mailto:tls@exemple.fr"));
        assert_eq!(judge_tls_rpt(&["v=TLSRPTv1".to_string()], true).verdict, Verdict::Improve);
        assert_eq!(judge_tls_rpt(&[], true).verdict, Verdict::Improve);
        assert_eq!(judge_tls_rpt(&[], false).verdict, Verdict::Info);
    }

    #[test]
    fn size_texts() {
        assert_eq!(size_text(0), "sans limite annoncée");
        assert_eq!(size_text(35_882_577), "34 Mo");
        assert_eq!(size_text(500), "1 Ko");
        assert_eq!(size_text(204_800), "200 Ko");
        assert_eq!(multitool_core::with_lang(multitool_core::Lang::En, || (size_text(35_882_577), size_text(500))), ("34 MB".to_string(), "1 KB".to_string()));
    }

    #[test]
    fn verdict_labels_follow_the_language() {
        multitool_core::with_lang(multitool_core::Lang::En, || {
            assert_eq!(
                [Verdict::Good, Verdict::Improve, Verdict::Problem, Verdict::Info].map(Verdict::label),
                ["Good", "To improve", "Problem", "Info"]
            );
        });
        assert_eq!(Verdict::Improve.label(), "À améliorer");
    }

}
