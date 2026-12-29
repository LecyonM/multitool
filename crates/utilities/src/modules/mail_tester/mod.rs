//! « Testeur de messagerie » : vérifie qu'un domaine reçoit et envoie son courrier correctement.
//!
//! - côté DNS : serveurs MX, SPF, DMARC, DKIM (si le sélecteur est donné), MTA-STS (enregistrement **et** politique
//!   téléchargée) et TLS-RPT, en réutilisant les jugements de « Requêtes DNS détaillées » ;
//! - côté serveur : pour chaque MX (ou un serveur choisi), dialogue SMTP jusqu'à `EHLO` et `STARTTLS` : bannière,
//!   chiffrement, version de TLS, certificat (confiance, nom, échéance), authentification, DNS inverse.
//!
//! **Aucun message n'est envoyé** : le dialogue s'arrête avant `MAIL FROM` (on ne teste donc ni relais ouvert, ni boîtes).
//!
//! - `smtp.rs`  : le dialogue (TCP, STARTTLS, TLS direct) et son faux serveur d'essai ;
//! - `judge.rs` : les règles de jugement, sans accès réseau.

mod judge;
mod smtp;

use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use multitool_core::i18n::tr;
use multitool_core::tf;
use multitool_core::{Field, Grid, Input, Output, ProgressUpdate, Registry, Utility, UtilityError, UtilityInfo};
use rustls::RootCertStore;
use serde_json::json;

use crate::modules::dns_lookup;
use crate::modules::tls_cert;
use judge::{Check, Verdict};
use smtp::Mode;

pub fn register(registry: &mut Registry) {
    registry.register(Box::new(MailTester));
}

pub struct MailTester;

/// Nombre maximal de serveurs MX contrôlés (les suivants ne sont que comptés).
const MAX_SERVERS: usize = 4;
const DNS_TIMEOUT: Duration = Duration::from_millis(3000);
const SMTP_TIMEOUT: Duration = Duration::from_secs(8);

/// Réglages de l'exécution, séparés de la saisie pour que les essais puissent viser de faux serveurs.
struct Settings {
    dns: SocketAddr,
    mta_sts_url: Option<String>,
    roots: RootCertStore,
    smtp_timeout: Duration,
}

impl Utility for MailTester {
    fn info(&self) -> UtilityInfo {
        UtilityInfo::new(
            "mail_tester",
            tr("Testeur de messagerie", "Mail tester"),
            tr("Contrôle la messagerie d'un domaine : MX, SPF, DKIM, DMARC, MTA-STS, puis dialogue avec chaque serveur (bannière, STARTTLS, certificat, DNS inverse). N'envoie aucun message.", "Checks a domain's mail setup: MX, SPF, DKIM, DMARC, MTA-STS, then talks to each server (banner, STARTTLS, certificate, reverse DNS). Sends no message."),
            "Réseau",
        ).watchable()
        .order(125)
    }

    fn fields(&self) -> Vec<Field> {
        vec![
            Field::text("domain", tr("Domaine à tester (ou une adresse e-mail)", "Domain to test (or an email address)")).placeholder(tr("exemple.com", "example.com")).optional(),
            Field::text("server", tr("Serveur de messagerie précis à tester (facultatif : sinon, les serveurs MX du domaine)", "Specific mail server to test (optional: otherwise, the domain's MX servers)"))
                .placeholder(tr("mail.exemple.com, mail.exemple.com:587 ou 192.168.1.5", "mail.example.com, mail.example.com:587 or 192.168.1.5"))
                .optional().advanced(),
            Field::select(
                "port",
                tr("Port à tester", "Port to test"),
                &[("25", tr("25 : réception de courrier entre serveurs", "25: mail reception between servers")), ("587", tr("587 : envoi par les utilisateurs (STARTTLS)", "587: sending by users (STARTTLS)")), ("465", tr("465 : envoi par les utilisateurs (TLS direct)", "465: sending by users (direct TLS)"))],
            )
            .default_value(json!("25")),
            Field::text("selector", tr("Sélecteur DKIM (facultatif)", "DKIM selector (optional)")).placeholder(tr("ex. default, google, selector1", "e.g. default, google, selector1")).optional().advanced(),
            Field::text("dns", tr("Serveur DNS à interroger (facultatif)", "DNS server to query (optional)")).placeholder(tr("vide = serveur de cette machine ; ex. 192.168.1.20", "empty = this machine's server; e.g. 192.168.1.20")).optional().advanced(),
        ]
    }

    fn run(&self, input: &Input) -> Result<Output, UtilityError> {
        self.run_with_progress(input, &|_| {})
    }

    fn run_with_progress(&self, input: &Input, progress: &dyn Fn(ProgressUpdate)) -> Result<Output, UtilityError> {
        let dns = match input.string("dns").trim() {
            "" => dns_lookup::default_server(),
            text => dns_lookup::parse_dns_server(text).ok_or_else(|| UtilityError::InvalidInput(tr("Le serveur DNS doit être une adresse IPv4, par exemple 192.168.1.20.", "The DNS server must be an IPv4 address, for example 192.168.1.20.").into()))?,
        };
        let settings = Settings { dns, mta_sts_url: std::env::var("MULTITOOL_MTA_STS_URL").ok(), roots: tls_cert::builtin_roots(), smtp_timeout: SMTP_TIMEOUT };
        run_with(input, &settings, progress)
    }
}

/// Un contrôle rattaché à ce qu'il concerne (le domaine ou un serveur).
struct Row {
    element: String,
    check: Check,
}

fn run_with(input: &Input, settings: &Settings, progress: &dyn Fn(ProgressUpdate)) -> Result<Output, UtilityError> {
    let domain = clean_domain(&input.string("domain")).map_err(UtilityError::InvalidInput)?;
    let default_port = input.string("port").trim().parse::<u16>().ok().filter(|p| matches!(p, 25 | 465 | 587)).unwrap_or(25);
    let server = input.string("server");
    let server = server.trim();
    if domain.is_empty() && server.is_empty() {
        return Err(UtilityError::InvalidInput(tr("Indiquez un domaine à tester, ou un serveur de messagerie précis.", "Enter a domain to test, or a specific mail server.").into()));
    }
    let direct = if server.is_empty() { None } else { Some(parse_server(server, default_port).map_err(UtilityError::InvalidInput)?) };

    let mut rows: Vec<Row> = Vec::new();
    let mut mx_hosts: Vec<String> = Vec::new();
    if !domain.is_empty() {
        progress(ProgressUpdate::indeterminate(tr("Lecture des enregistrements DNS du domaine…", "Reading the domain's DNS records…")));
        mx_hosts = domain_checks(&domain, input.string("selector").trim(), settings, &mut rows);
    }

    let targets: Vec<(String, u16)> = match &direct {
        Some((host, port)) => vec![(host.clone(), *port)],
        None => mx_hosts.iter().take(MAX_SERVERS).map(|h| (h.clone(), default_port)).collect(),
    };
    let skipped = if direct.is_some() { 0 } else { mx_hosts.len().saturating_sub(MAX_SERVERS) };
    if !targets.is_empty() {
        progress(ProgressUpdate::indeterminate(tf!("Dialogue avec {} serveur(s) de messagerie…", "Talking to {} mail server(s)…", targets.len())));
    }
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64);
    let results: Vec<(String, u16, Vec<Check>)> = thread::scope(|scope| {
        let handles: Vec<_> = targets.iter().map(|(host, port)| scope.spawn(move || (host.clone(), *port, test_server(host, *port, settings, now)))).collect();
        handles.into_iter().zip(&targets).map(|(h, (host, port))| h.join().unwrap_or_else(|_| (host.clone(), *port, vec![Check::new(tr("Test", "Test"), Verdict::Problem, tr("erreur interne", "internal error"))]))).collect()
    });
    let blocked_port_25 = results.iter().any(|(_, port, checks)| *port == 25 && checks.iter().any(|c| c.name == tr("Connexion", "Connection") && c.verdict == Verdict::Problem && ["délai dépassé", "timed out"].iter().any(|words| c.detail.contains(words))));
    for (host, port, checks) in results {
        let element = if targets.len() > 1 || !domain.is_empty() { format!("{host}:{port}") } else { host };
        rows.extend(checks.into_iter().map(|check| Row { element: element.clone(), check }));
    }
    progress(ProgressUpdate::new(1.0, tr("Test terminé", "Test finished")));
    Ok(report(&domain, &targets, skipped, &rows, blocked_port_25))
}

/// Contrôles DNS du domaine ; renvoie les serveurs MX triés par priorité (sans le MX nul).
fn domain_checks(domain: &str, selector: &str, settings: &Settings, rows: &mut Vec<Row>) -> Vec<String> {
    let dns = settings.dns;
    let mx_records = dns_lookup::values(dns, domain, 15, DNS_TIMEOUT);
    let mut add = |name: &str, check: Check| rows.push(Row { element: domain.to_string(), check: Check { name: name.to_string(), ..check } });

    add(tr("MX (réception du courrier)", "MX (mail reception)"), Check::from_score("", dns_lookup::analyze_mx(&mx_records)));
    add(tr("SPF (expéditeurs autorisés)", "SPF (authorized senders)"), Check::from_score("", dns_lookup::analyze_spf(&dns_lookup::values(dns, domain, 16, DNS_TIMEOUT))));
    add(tr("DMARC (que faire des faux courriers)", "DMARC (what to do with forged mail)"), Check::from_score("", dns_lookup::analyze_dmarc(&dns_lookup::values(dns, &format!("_dmarc.{domain}"), 16, DNS_TIMEOUT))));
    if !selector.is_empty() {
        let key = dns_lookup::values(dns, &format!("{selector}._domainkey.{domain}"), 16, DNS_TIMEOUT);
        add(&tf!("DKIM (signature, sélecteur « {selector} »)", "DKIM (signature, selector “{selector}”)"), Check::from_score("", dns_lookup::analyze_dkim(&key)));
    }

    let hosts = mx_hosts(&mx_records);
    let sts_txt = dns_lookup::values(dns, &format!("_mta-sts.{domain}"), 16, DNS_TIMEOUT);
    let has_sts = sts_txt.iter().any(|t| t.trim().to_ascii_lowercase().starts_with("v=stsv1"));
    let policy = has_sts.then(|| {
        let url = settings.mta_sts_url.clone().unwrap_or_else(|| format!("https://mta-sts.{domain}/.well-known/mta-sts.txt"));
        fetch_policy(&url)
    });
    add(tr("MTA-STS (chiffrement exigé)", "MTA-STS (encryption required)"), judge::judge_mta_sts(&sts_txt, policy, &hosts));
    add(tr("TLS-RPT (rapports de chiffrement)", "TLS-RPT (encryption reports)"), judge::judge_tls_rpt(&dns_lookup::values(dns, &format!("_smtp._tls.{domain}"), 16, DNS_TIMEOUT), has_sts));
    hosts
}

/// Serveurs MX (« 10 mail.exemple.fr ») triés par priorité ; le MX nul (« 0 . ») est ignoré.
fn mx_hosts(records: &[String]) -> Vec<String> {
    let mut list: Vec<(u32, String)> = records
        .iter()
        .filter_map(|r| {
            let (pref, host) = r.split_once(' ')?;
            let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
            (!host.is_empty()).then(|| (pref.parse().unwrap_or(u32::MAX), host))
        })
        .collect();
    list.sort();
    list.dedup_by(|a, b| a.1 == b.1);
    list.into_iter().map(|(_, host)| host).collect()
}

/// Télécharge la politique MTA-STS (8 s au plus, redirections refusées comme l'exige la norme).
fn fetch_policy(url: &str) -> Result<String, String> {
    let config = ureq::Agent::config_builder()
        .user_agent(tr("Multitool (test de messagerie)", "Multitool (mail test)"))
        .timeout_global(Some(Duration::from_secs(8)))
        .max_redirects(0)
        .http_status_as_error(true)
        .build();
    let agent = ureq::Agent::new_with_config(config);
    let mut response = agent.get(url).call().map_err(|e| match e {
        ureq::Error::StatusCode(code) => tf!("erreur HTTP {code} sur {url}", "HTTP error {code} on {url}"),
        ureq::Error::HostNotFound => tf!("le site mta-sts de ce domaine est introuvable ({url})", "this domain's mta-sts site cannot be found ({url})"),
        ureq::Error::Timeout(_) => tf!("{url} ne répond pas (délai dépassé)", "{url} is not responding (timed out)"),
        other => format!("{other}"),
    })?;
    response.body_mut().with_config().limit(64 * 1024).read_to_string().map_err(|e| tf!("lecture impossible : {e}", "unreadable: {e}"))
}

/// Dialogue avec un serveur et jugement ; une connexion impossible devient un constat, pas une erreur.
fn test_server(host: &str, port: u16, settings: &Settings, now: i64) -> Vec<Check> {
    let addrs: Vec<SocketAddr> = match (host, port).to_socket_addrs() {
        Ok(list) => list.collect(),
        Err(_) => return vec![Check::new(tr("Connexion", "Connection"), Verdict::Problem, tf!("« {host} » est introuvable (nom inconnu du DNS)", "“{host}” was not found (name unknown to DNS)"))],
    };
    let mode = if port == 465 { Mode::Implicit } else { Mode::Starttls };
    match smtp::probe(&addrs, host, mode, settings.roots.clone(), settings.smtp_timeout) {
        Err(why) => vec![Check::new(tr("Connexion", "Connection"), Verdict::Problem, why)],
        Ok(probe) => {
            let mut checks = judge::judge_server(&probe, mode, port, now);
            checks.push(reverse_check(probe.address.ip(), settings));
            checks
        }
    }
}

/// DNS inverse de l'adresse, avec le contrôle « aller-retour » (le nom retrouvé redonne-t-il l'adresse ?).
fn reverse_check(ip: IpAddr, settings: &Settings) -> Check {
    let local = match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private() || v4.is_link_local(),
        IpAddr::V6(v6) => v6.is_loopback() || (v6.segments()[0] & 0xfe00) == 0xfc00,
    };
    if local {
        return judge::judge_reverse(ip, &[], false);
    }
    let names: Vec<String> = dns_lookup::values(settings.dns, &dns_lookup::reverse_name(ip), 12, DNS_TIMEOUT).into_iter().map(|n| n.trim_end_matches('.').to_string()).collect();
    let confirmed = names.iter().any(|name| (name.as_str(), 0).to_socket_addrs().is_ok_and(|mut a| a.any(|s| s.ip() == ip)));
    judge::judge_reverse(ip, &names, confirmed)
}

fn report(domain: &str, targets: &[(String, u16)], skipped: usize, rows: &[Row], blocked_port_25: bool) -> Output {
    let checks: Vec<Check> = rows.iter().map(|r| r.check.clone()).collect();
    let (percent, [good, improve, problems]) = judge::score(&checks);
    let verdict = match percent {
        90..=100 => tr("solide", "solid"),
        60..=89 => tr("correct, quelques points à renforcer", "fair, a few points to strengthen"),
        _ => "insuffisant",
    };
    let mut table: Vec<(String, String)> = Vec::new();
    if !domain.is_empty() {
        table.push((tr("Domaine", "Domain").into(), domain.to_string()));
    }
    if !targets.is_empty() {
        let list: Vec<String> = targets.iter().map(|(h, p)| format!("{h}:{p}")).collect();
        table.push((tr("Serveurs testés", "Servers tested").into(), list.join(", ")));
    }
    table.push((tr("Score", "Score").into(), format!("{percent} % ({verdict})")));
    table.push((tr("Contrôles", "Checks").into(), tf!("{good} bon(s), {improve} à améliorer, {problems} problème(s)", "{good} good, {improve} to improve, {problems} problem(s)")));

    let mut grid = Grid::new(&[tr("Élément", "Item"), tr("Contrôle", "Check"), tr("Verdict", "Verdict"), tr("Détail", "Detail")]);
    for row in rows {
        grid.push(vec![row.element.clone(), row.check.name.clone(), row.check.verdict.label().to_string(), row.check.detail.clone()]);
    }
    let mut notes = vec![tr("Aucun message n'a été envoyé : le dialogue s'arrête avant MAIL FROM, donc ni relais ouvert ni boîte aux lettres n'ont été testés.", "No message was sent: the dialogue stops before MAIL FROM, so neither open relay nor mailbox were tested.").to_string()];
    if skipped > 0 {
        notes.push(tf!("{skipped} autre(s) serveur(s) MX n'ont pas été testés ({MAX_SERVERS} au plus) : indiquez-en un dans « Serveur de messagerie précis » pour le contrôler.", "{skipped} other MX server(s) were not tested ({MAX_SERVERS} at most): enter one in “Specific mail server” to check it."));
    }
    if blocked_port_25 {
        notes.push(tr("Le port 25 ne répond pas : la plupart des fournisseurs d'accès et des hébergeurs le bloquent en sortie pour limiter les spams. Essayez depuis un réseau professionnel, ou testez le port 587 ou 465 d'un serveur d'envoi.", "Port 25 is not responding: most internet providers and hosting companies block it outbound to limit spam. Try from a business network, or test port 587 or 465 of a sending server.").to_string());
    }
    Output::table(table).with_grid(grid).with_text(notes.join("\n\n"))
}

/// Nom de domaine saisi (ou adresse e-mail dont on garde la partie après « @ ») ; vide si rien n'est saisi.
fn clean_domain(text: &str) -> Result<String, String> {
    let text = text.trim();
    if text.is_empty() {
        return Ok(String::new());
    }
    let name = text.rsplit('@').next().unwrap_or(text).trim_start_matches("https://").trim_start_matches("http://").split('/').next().unwrap_or("").trim_end_matches('.').to_lowercase();
    let valid = !name.is_empty()
        && name.len() <= 253
        && name.contains('.')
        && name.split('.').all(|l| !l.is_empty() && l.len() <= 63 && !l.starts_with('-') && !l.ends_with('-') && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'));
    if valid {
        Ok(name)
    } else {
        Err(tr("Saisissez un nom de domaine valide (exemple.com) ou une adresse e-mail.", "Enter a valid domain name (example.com) or an email address.").into())
    }
}

/// `hôte`, `hôte:port` ou `[ipv6]:port` ; le port par défaut est celui de la liste.
fn parse_server(text: &str, default_port: u16) -> Result<(String, u16), String> {
    let bad = || tr("Serveur invalide : saisissez un nom ou une adresse, avec éventuellement un port (mail.exemple.com:587).", "Invalid server: enter a name or an address, optionally with a port (mail.example.com:587).").to_string();
    let (host, port) = if let Some(rest) = text.strip_prefix('[') {
        let (host, tail) = rest.split_once(']').ok_or_else(bad)?;
        let port = match tail.strip_prefix(':') {
            Some(p) => p.parse::<u16>().map_err(|_| bad())?,
            None if tail.is_empty() => default_port,
            None => return Err(bad()),
        };
        (host.to_string(), port)
    } else if text.matches(':').count() == 1 {
        let (host, port) = text.split_once(':').ok_or_else(bad)?;
        (host.to_string(), port.parse::<u16>().map_err(|_| bad())?)
    } else {
        (text.to_string(), default_port)
    };
    if host.is_empty() || port == 0 || host.chars().any(|c| c.is_whitespace() || c == '/') {
        return Err(bad());
    }
    Ok((host, port))
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::{TcpListener, UdpSocket};

    use super::smtp::testing::{serve, Fake};
    use super::*;

    fn settings(dns: SocketAddr, policy_url: Option<String>) -> Settings {
        Settings { dns, mta_sts_url: policy_url, roots: tls_cert::builtin_roots(), smtp_timeout: Duration::from_secs(5) }
    }

    fn nowhere() -> SocketAddr {
        "127.0.0.1:9".parse().unwrap()
    }

    fn rr(kind: u16, rdata: &[u8]) -> Vec<u8> {
        let mut v = vec![0xc0, 0x0c];
        v.extend_from_slice(&kind.to_be_bytes());
        v.extend_from_slice(&[0, 1, 0, 0, 1, 0]);
        v.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        v.extend_from_slice(rdata);
        v
    }

    fn name_bytes(n: &str) -> Vec<u8> {
        let mut v = Vec::new();
        for l in n.split('.') {
            v.push(l.len() as u8);
            v.extend_from_slice(l.as_bytes());
        }
        v.push(0);
        v
    }

    fn txt(text: &str) -> Vec<u8> {
        let mut data = Vec::new();
        for chunk in text.as_bytes().chunks(200) {
            data.push(chunk.len() as u8);
            data.extend_from_slice(chunk);
        }
        rr(16, &data)
    }

    /// Faux DNS : répond selon le nom demandé (sous la forme lisible `_dmarc.exemple.fr`) et le type.
    fn fake_dns(answers: Vec<(&'static str, u16, Vec<Vec<u8>>)>) -> SocketAddr {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = socket.local_addr().unwrap();
        thread::spawn(move || {
            let mut buf = [0u8; 512];
            while let Ok((n, from)) = socket.recv_from(&mut buf) {
                let q = &buf[..n];
                let qtype = u16::from_be_bytes([q[n - 4], q[n - 3]]);
                let mut labels = Vec::new();
                let mut i = 12;
                while q[i] != 0 {
                    labels.push(String::from_utf8_lossy(&q[i + 1..i + 1 + q[i] as usize]).into_owned());
                    i += 1 + q[i] as usize;
                }
                let name = labels.join(".");
                let list: Vec<&Vec<u8>> = answers.iter().filter(|(n, k, _)| *n == name && *k == qtype).flat_map(|(_, _, v)| v.iter()).collect();
                let mut reply = q.to_vec();
                reply[2] = 0x81;
                reply[3] = 0x80;
                reply[6..8].copy_from_slice(&(list.len() as u16).to_be_bytes());
                for r in list {
                    reply.extend_from_slice(r);
                }
                let _ = socket.send_to(&reply, from);
            }
        });
        addr
    }

    /// Faux serveur HTTP qui sert un texte fixe (la politique MTA-STS) avec le code donné.
    fn fake_http(status: u16, body: &'static str) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        thread::spawn(move || {
            while let Ok((mut s, _)) = listener.accept() {
                let mut buf = [0u8; 2048];
                let _ = s.read(&mut buf);
                let _ = write!(s, "HTTP/1.1 {status} X\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
            }
        });
        format!("http://127.0.0.1:{port}/.well-known/mta-sts.txt")
    }

    fn verdict_of(rows: &Grid, element_contains: &str, check: &str) -> String {
        let found = rows.rows.iter().find(|r| r[0].contains(element_contains) && r[1].starts_with(check)).unwrap_or_else(|| panic!("ligne « {check} » absente : {:?}", rows.rows));
        found[2].clone()
    }

    #[test]
    fn server_and_domain_inputs_are_parsed() {
        assert_eq!(parse_server("mail.exemple.com", 25).unwrap(), ("mail.exemple.com".into(), 25));
        assert_eq!(parse_server("mail.exemple.com:587", 25).unwrap(), ("mail.exemple.com".into(), 587));
        assert_eq!(parse_server("192.168.1.5", 465).unwrap(), ("192.168.1.5".into(), 465));
        assert_eq!(parse_server("[::1]:2525", 25).unwrap(), ("::1".into(), 2525));
        assert_eq!(parse_server("[::1]", 587).unwrap(), ("::1".into(), 587));
        for bad in ["", "a:b", "mail:0", "[::1", "mail exemple", "http://x/", "[::1]x"] {
            assert!(parse_server(bad, 25).is_err(), "{bad}");
        }
        assert_eq!(clean_domain("  Alice@Exemple.FR ").unwrap(), "exemple.fr");
        assert_eq!(clean_domain("https://exemple.fr/page").unwrap(), "exemple.fr");
        assert_eq!(clean_domain("exemple.fr.").unwrap(), "exemple.fr");
        assert_eq!(clean_domain("").unwrap(), "");
        for bad in ["localhost", "a b.fr", "-x.fr", "x..fr", "exemple$.fr"] {
            assert!(clean_domain(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn mx_records_are_sorted_and_the_null_mx_ignored() {
        let records = vec!["20 b.exemple.fr.".into(), "10 A.exemple.fr".into(), "20 b.exemple.fr".into(), "0 .".into()];
        assert_eq!(mx_hosts(&records), vec!["a.exemple.fr", "b.exemple.fr"]);
        assert!(mx_hosts(&[]).is_empty());
    }

    #[test]
    fn nothing_to_test_is_refused() {
        let s = settings(nowhere(), None);
        let err = run_with(&Input::new(), &s, &|_| {}).unwrap_err();
        assert!(matches!(err, UtilityError::InvalidInput(m) if m.contains("domaine")));
        let err = run_with(&Input::new().with("domain", "pas un domaine"), &s, &|_| {}).unwrap_err();
        assert!(matches!(err, UtilityError::InvalidInput(_)));
        let err = MailTester.run(&Input::new().with("domain", "exemple.fr").with("dns", "pas une adresse")).unwrap_err();
        assert!(matches!(err, UtilityError::InvalidInput(m) if m.contains("DNS")));
    }

    #[test]
    fn a_direct_server_test_reports_encryption_certificate_and_auth() {
        let addr = serve(Fake::starttls("localhost"));
        let input = Input::new().with("server", format!("127.0.0.1:{}", addr.port()));
        let output = run_with(&input, &settings(nowhere(), None), &|_| {}).unwrap();
        let grid = output.grid.as_ref().unwrap();
        assert_eq!(grid.columns, vec!["Élément", "Contrôle", "Verdict", "Détail"]);
        assert_eq!(verdict_of(grid, "127.0.0.1", "Connexion"), "Bon");
        assert_eq!(verdict_of(grid, "127.0.0.1", "Chiffrement"), "Bon");
        assert_eq!(verdict_of(grid, "127.0.0.1", "Version de TLS"), "Bon");
        // certificat auto-signé sur un port autre que 25 : un logiciel d'utilisateur le refuserait (le port 25, plus tolérant, est jugé dans judge.rs)
        assert_eq!(verdict_of(grid, "127.0.0.1", "Certificat"), "Problème");
        assert_eq!(verdict_of(grid, "127.0.0.1", "Échéance"), "Bon");
        assert_eq!(verdict_of(grid, "127.0.0.1", "Authentification"), "Bon");
        assert_eq!(verdict_of(grid, "127.0.0.1", "DNS inverse"), "Info");
        assert_eq!(verdict_of(grid, "127.0.0.1", "Taille"), "Info");
        assert!(output.table.iter().any(|e| e.label == "Score"), "{:?}", output.table);
        assert!(!output.table.iter().any(|e| e.label == "Domaine"));
        assert!(output.text.contains("Aucun message n'a été envoyé"), "{}", output.text);
    }

    #[test]
    fn a_dead_port_is_a_finding_not_an_error() {
        let free = {
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let output = run_with(&Input::new().with("server", format!("127.0.0.1:{free}")), &settings(nowhere(), None), &|_| {}).unwrap();
        let grid = output.grid.as_ref().unwrap();
        assert_eq!(verdict_of(grid, "127.0.0.1", "Connexion"), "Problème");
        assert!(grid.rows[0][3].contains("refusée"), "{:?}", grid.rows[0]);
        let score = output.table.iter().find(|e| e.label == "Score").unwrap();
        assert!(score.value.starts_with("0 %"), "{}", score.value);
    }

    #[test]
    fn a_whole_domain_is_checked_through_dns_mta_sts_and_the_mx_server() {
        let smtp = serve(Fake::starttls("localhost"));
        let mx = {
            let mut data = 10u16.to_be_bytes().to_vec();
            data.extend_from_slice(&name_bytes("localhost"));
            rr(15, &data)
        };
        let dns = fake_dns(vec![
            ("exemple.fr", 15, vec![mx]),
            ("exemple.fr", 16, vec![txt("v=spf1 mx -all")]),
            ("_dmarc.exemple.fr", 16, vec![txt("v=DMARC1; p=reject; rua=mailto:d@exemple.fr")]),
            ("_mta-sts.exemple.fr", 16, vec![txt("v=STSv1; id=1")]),
            ("_smtp._tls.exemple.fr", 16, vec![txt("v=TLSRPTv1; rua=mailto:t@exemple.fr")]),
            ("sel._domainkey.exemple.fr", 16, vec![txt(&format!("v=DKIM1; k=rsa; p={}", "A".repeat(380)))]),
        ]);
        let policy = fake_http(200, "version: STSv1\nmode: enforce\nmx: localhost\nmax_age: 2592000\n");
        // Le test vise le faux serveur par « server » : le MX du DNS est « localhost », sur le port 25 que l'on ne peut pas ouvrir ici.
        // On teste donc d'abord la partie DNS seule, puis le serveur direct, puis leur assemblage.
        let input = Input::new().with("domain", "exemple.fr").with("selector", "sel").with("server", format!("localhost:{}", smtp.port()));
        let output = run_with(&input, &settings(dns, Some(policy)), &|_| {}).unwrap();
        let grid = output.grid.as_ref().unwrap();
        for (check, expected) in [
            ("MX", "À améliorer"), // un seul MX : aucun serveur de secours
            ("SPF", "Bon"),
            ("DMARC", "Bon"),
            ("DKIM", "Bon"),
            ("MTA-STS", "Bon"),
            ("TLS-RPT", "Bon"),
        ] {
            assert_eq!(verdict_of(grid, "exemple.fr", check), expected, "{check}");
        }
        assert_eq!(verdict_of(grid, "localhost:", "Chiffrement"), "Bon");
        assert!(output.table.iter().any(|e| e.label == "Domaine" && e.value == "exemple.fr"));
        let by_element: Vec<&str> = grid.rows.iter().map(|r| r[0].as_str()).collect();
        assert!(by_element.contains(&"exemple.fr") && by_element.iter().any(|e| e.starts_with("localhost:")), "{by_element:?}");
    }

    #[test]
    fn a_domain_with_no_mail_setup_scores_badly_and_says_why() {
        let dns = fake_dns(vec![]);
        let output = run_with(&Input::new().with("domain", "vide.fr"), &settings(dns, None), &|_| {}).unwrap();
        let grid = output.grid.as_ref().unwrap();
        assert_eq!(verdict_of(grid, "vide.fr", "MX"), "Problème");
        assert_eq!(verdict_of(grid, "vide.fr", "SPF"), "Problème");
        assert_eq!(verdict_of(grid, "vide.fr", "DMARC"), "Problème");
        assert_eq!(verdict_of(grid, "vide.fr", "MTA-STS"), "À améliorer");
        assert_eq!(verdict_of(grid, "vide.fr", "TLS-RPT"), "Info");
        assert!(!grid.rows.iter().any(|r| r[1].starts_with("DKIM")), "pas de sélecteur : pas de contrôle DKIM");
        assert!(!output.table.iter().any(|e| e.label == "Serveurs testés"), "aucun MX : aucun serveur");
    }

    #[test]
    fn a_broken_mta_sts_policy_is_reported() {
        let dns = fake_dns(vec![("vide.fr", 16, vec![]), ("_mta-sts.vide.fr", 16, vec![txt("v=STSv1; id=1")])]);
        let url = fake_http(404, "introuvable");
        let output = run_with(&Input::new().with("domain", "vide.fr"), &settings(dns, Some(url)), &|_| {}).unwrap();
        let grid = output.grid.as_ref().unwrap();
        assert_eq!(verdict_of(grid, "vide.fr", "MTA-STS"), "Problème");
        let detail = &grid.rows.iter().find(|r| r[1].starts_with("MTA-STS")).unwrap()[3];
        assert!(detail.contains("404"), "{detail}");
        assert_eq!(verdict_of(grid, "vide.fr", "TLS-RPT"), "À améliorer", "avec MTA-STS, l'absence de TLS-RPT est signalée");
    }

    #[test]
    fn the_registered_tool_has_the_expected_shape() {
        let info = MailTester.info();
        assert_eq!(info.id, "mail_tester");
        let fields = MailTester.fields();
        let ids: Vec<&str> = fields.iter().map(|f| f.id.as_str()).collect();
        assert_eq!(ids, vec!["domain", "server", "port", "selector", "dns"]);
    }
}
