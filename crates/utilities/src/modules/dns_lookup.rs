//! « Requêtes DNS détaillées » : A, AAAA, MX, TXT, NS, CNAME, SOA, CAA et DNS inverse (PTR) d'un nom, auprès du serveur de la
//! machine, d'un serveur choisi ou de plusieurs serveurs publics à la fois (pour voir si une modification DNS s'est propagée).
//! La requête UDP (repli TCP si la réponse est tronquée) est écrite à la main : aucune dépendance, aucun droit spécial.

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
use std::thread;
use std::time::{Duration, Instant};

use multitool_core::i18n::tr;
use multitool_core::tf;
use multitool_core::{Field, Grid, Input, Output, Utility, UtilityError, UtilityInfo};
use serde_json::json;

use super::network_diagnostics::connection_info::dns_servers;

pub fn register(registry: &mut multitool_core::Registry) {
    registry.register(Box::new(DnsLookup));
}

pub struct DnsLookup;

type Exchange = Result<(Response, Duration), String>;

const TIMEOUT: Duration = Duration::from_millis(3000);
const PUBLIC: [(&str, Ipv4Addr); 4] = [
    ("Cloudflare", Ipv4Addr::new(1, 1, 1, 1)),
    ("Google", Ipv4Addr::new(8, 8, 8, 8)),
    ("Quad9", Ipv4Addr::new(9, 9, 9, 9)),
    ("OpenDNS", Ipv4Addr::new(208, 67, 222, 222)),
];
const TYPES: [(&str, u16); 9] = [("A", 1), ("AAAA", 28), ("MX", 15), ("TXT", 16), ("NS", 2), ("CNAME", 5), ("SOA", 6), ("CAA", 257), ("PTR", 12)];

/// Nom d'un type d'enregistrement DNS d'après son numéro (`TYPE123` si inconnu).
fn type_name(t: u16) -> String {
    TYPES.iter().find(|(_, n)| *n == t).map(|(s, _)| (*s).to_string()).unwrap_or_else(|| format!("TYPE{t}"))
}

impl Utility for DnsLookup {
    fn info(&self) -> UtilityInfo {
        UtilityInfo::new(
            "dns_lookup",
            tr("Requêtes DNS détaillées", "Detailed DNS queries"),
            tr("Interroge les enregistrements DNS d'un nom (A, AAAA, MX, TXT, NS, SOA, CAA, inverse) et compare plusieurs serveurs pour suivre une propagation.", "Queries the DNS records of a name (A, AAAA, MX, TXT, NS, SOA, CAA, reverse) and compares several servers to follow a propagation."),
            "Réseau",
        ).watchable().order(120)
    }

    fn fields(&self) -> Vec<Field> {
        vec![
            Field::text("name", tr("Nom de domaine ou adresse IP (pour le DNS inverse)", "Domain name or IP address (for reverse DNS)")).default_value(json!("wikipedia.org")).placeholder(tr("exemple.com ou 8.8.8.8", "example.com or 8.8.8.8")),
            Field::select(
                "kind",
                tr("Type d'enregistrement", "Record type"),
                &[("ALL", tr("Tous les types courants", "All common types")), ("MAIL", tr("Sécurité du courrier (SPF, DMARC, DKIM, MX)", "Mail security (SPF, DMARC, DKIM, MX)")), ("A", tr("A (adresse IPv4)", "A (IPv4 address)")), ("AAAA", tr("AAAA (adresse IPv6)", "AAAA (IPv6 address)")), ("MX", tr("MX (serveurs de messagerie)", "MX (mail servers)")), ("TXT", tr("TXT (SPF, DKIM, vérifications…)", "TXT (SPF, DKIM, verifications…)")), ("NS", tr("NS (serveurs de noms)", "NS (name servers)")), ("CNAME", tr("CNAME (alias)", "CNAME (alias)")), ("SOA", tr("SOA (autorité de la zone)", "SOA (zone authority)")), ("CAA", tr("CAA (autorités de certification autorisées)", "CAA (authorized certificate authorities)"))],
            ),
            Field::text("selector", tr("Sélecteur DKIM (mode courrier, facultatif)", "DKIM selector (mail mode, optional)")).placeholder(tr("ex. default, google, selector1", "e.g. default, google, selector1")).optional().advanced(),
            Field::text("server", tr("Serveur DNS à interroger", "DNS server to query")).placeholder(tr("vide = serveur de cette machine ; ex. 192.168.1.20", "empty = this machine's server; e.g. 192.168.1.20")).optional().advanced(),
            Field::checkbox("compare", tr("Comparer plusieurs serveurs publics (propagation)", "Compare several public servers (propagation)")).default_value(json!(false)),
        ]
    }

    fn run(&self, input: &Input) -> Result<Output, UtilityError> {
        let bad = UtilityError::InvalidInput;
        let raw = input.string("name");
        let kind = input.string("kind");
        let (name, kind) = match raw.trim().parse::<IpAddr>() {
            Ok(ip) => (reverse_name(ip), "PTR".to_string()),
            Err(_) => (clean_name(&raw).map_err(bad)?, if kind.is_empty() { "ALL".into() } else { kind }),
        };
        let custom = input.string("server");
        let mut servers: Vec<(String, SocketAddr)> = Vec::new();
        if !custom.trim().is_empty() {
            servers.push((tr("Votre serveur", "Your server").into(), parse_server(custom.trim()).ok_or_else(|| UtilityError::InvalidInput(tr("Le serveur DNS doit être une adresse IPv4, par exemple 192.168.1.20.", "The DNS server must be an IPv4 address, for example 192.168.1.20.").into()))?));
        } else {
            for ip in dns_servers().into_iter().take(1) {
                servers.push((tr("Cette machine", "This machine").into(), SocketAddr::new(IpAddr::V4(ip), 53)));
            }
            if servers.is_empty() {
                servers.push(("Cloudflare".into(), SocketAddr::new(IpAddr::V4(PUBLIC[0].1), 53)));
            }
        }
        if kind == "MAIL" && !input.bool("compare") {
            let selector = input.string("selector");
            return Ok(mail_check(servers[0].1, &name, selector.trim(), TIMEOUT));
        }
        if input.bool("compare") {
            let qtype = if kind == "ALL" || kind == "MAIL" { 1 } else { type_code(&kind).ok_or_else(|| UtilityError::InvalidInput(tf!("Type inconnu : {kind}", "Unknown type: {kind}")))? };
            for (label, ip) in PUBLIC {
                servers.push((label.into(), SocketAddr::new(IpAddr::V4(ip), 53)));
            }
            servers.dedup_by(|a, b| a.1 == b.1);
            return Ok(compare(&servers, &name, qtype, TIMEOUT));
        }
        let kinds: Vec<u16> = if kind == "ALL" { vec![1, 28, 15, 2, 16, 6, 257] } else { vec![type_code(&kind).ok_or_else(|| UtilityError::InvalidInput(tf!("Type inconnu : {kind}", "Unknown type: {kind}")))?] };
        Ok(lookup(servers[0].1, &servers[0].0, &name, &kinds, TIMEOUT))
    }
}

/// Analyse du courrier d'un domaine : MX, SPF, DMARC et, si un sélecteur est donné, DKIM.
pub fn mail_check(server: SocketAddr, domain: &str, selector: &str, timeout: Duration) -> Output {
    let txt_of = |name: &str| -> Vec<String> {
        exchange(server, name, 16, timeout).map(|(r, _)| r.records.into_iter().filter(|r| r.kind == 16).map(|r| r.value).collect()).unwrap_or_default()
    };
    let mx: Vec<String> = exchange(server, domain, 15, timeout)
        .map(|(r, _)| r.records.into_iter().filter(|r| r.kind == 15).map(|r| r.value).collect())
        .unwrap_or_default();
    let domain_txt = txt_of(domain);
    let dmarc_txt = txt_of(&format!("_dmarc.{domain}"));
    let mut grid = Grid::new(&[tr("Contrôle", "Check"), tr("Verdict", "Verdict"), tr("Détail", "Detail")]);
    let mut score = 0;
    let mut total = 0;
    let mut add = |grid: &mut Grid, name: &str, check: (u8, String)| {
        total += 2;
        score += u32::from(check.0);
        let verdict = match check.0 {
            2 => tr("Bon", "Good"),
            1 => tr("À améliorer", "To improve"),
            _ => tr("Absent ou faible", "Missing or weak"),
        };
        grid.push(vec![name.to_string(), verdict.into(), check.1]);
    };
    add(&mut grid, tr("MX (réception du courrier)", "MX (mail reception)"), analyze_mx(&mx));
    add(&mut grid, tr("SPF (expéditeurs autorisés)", "SPF (authorized senders)"), analyze_spf(&domain_txt));
    add(&mut grid, tr("DMARC (que faire des faux courriers)", "DMARC (what to do with forged mail)"), analyze_dmarc(&dmarc_txt));
    if !selector.is_empty() {
        let dkim = txt_of(&format!("{selector}._domainkey.{domain}"));
        add(&mut grid, &tf!("DKIM (signature, sélecteur « {selector} »)", "DKIM (signature, selector “{selector}”)"), analyze_dkim(&dkim));
    }
    let percent = score * 100 / total.max(1);
    let verdict = match percent {
        90..=100 => tr("solide", "solid"),
        60..=89 => tr("correct, quelques points à renforcer", "fair, a few points to strengthen"),
        _ => tr("insuffisant : le domaine peut être usurpé facilement", "insufficient: the domain can be spoofed easily"),
    };
    Output::table(vec![
        (tr("Domaine", "Domain").to_string(), domain.to_string()),
        (tr("Serveur", "Server").into(), server.ip().to_string()),
        (tr("Score courrier", "Mail score").into(), format!("{percent} % ({verdict})")),
    ])
    .with_grid(grid)
    .with_text(tr("SPF liste les serveurs autorisés à envoyer pour le domaine, DKIM signe les messages, DMARC dit au destinataire quoi faire des faux (none = observer, quarantine = spam, reject = refuser). Sans sélecteur, DKIM n'est pas testé : le sélecteur figure dans l'en-tête « DKIM-Signature » d'un message reçu (s=…).", "SPF lists the servers allowed to send for the domain, DKIM signs the messages, DMARC tells the recipient what to do with forged ones (none = observe, quarantine = spam, reject = refuse). Without a selector, DKIM is not tested: the selector appears in the “DKIM-Signature” header of a received message (s=…)."))
}

/// Valeurs des enregistrements d'un type pour un nom (vide si le serveur ne répond pas ou si rien n'existe).
pub fn values(server: SocketAddr, name: &str, qtype: u16, timeout: Duration) -> Vec<String> {
    exchange(server, name, qtype, timeout)
        .map(|(r, _)| r.records.into_iter().filter(|r| r.kind == qtype).map(|r| r.value).collect())
        .unwrap_or_default()
}

/// Serveur DNS par défaut : celui de cette machine, sinon Cloudflare.
pub fn default_server() -> SocketAddr {
    let ip = dns_servers().into_iter().next().unwrap_or(PUBLIC[0].1);
    SocketAddr::new(IpAddr::V4(ip), 53)
}

/// Adresse d'un serveur DNS saisie par l'utilisateur (IPv4, port 53 par défaut) ; `None` si elle est invalide.
pub fn parse_dns_server(text: &str) -> Option<SocketAddr> {
    parse_server(text)
}

/// 2 = bon, 1 = à améliorer, 0 = absent ; avec le détail en français.
pub fn analyze_mx(records: &[String]) -> (u8, String) {
    if records.is_empty() {
        return (0, tr("aucun serveur de messagerie : le domaine ne reçoit pas de courrier (ou utilise l'adresse A)", "no mail server: the domain does not receive mail (or uses its A address)").into());
    }
    if records.iter().any(|r| r.trim_end().ends_with(" .") || r.trim() == "0 .") {
        return (1, tr("MX nul (« . ») : le domaine déclare ne jamais recevoir de courrier", "null MX (“.”): the domain declares it never receives mail").into());
    }
    let n = records.len();
    (if n >= 2 { 2 } else { 1 }, tf!("{n} serveur(s) : {}{}", "{n} server(s): {}{}", records.join(", "), if n < 2 { tr(" — un seul : pas de secours s'il tombe", " — only one: no backup if it goes down") } else { "" }))
}

/// Évalue l'enregistrement SPF parmi les TXT : note (0 = absent, en double ou sans effet, 1 = souple ou incomplet, 2 = strict `-all`) et explication ; signale aussi le dépassement de 10 recherches DNS.
pub fn analyze_spf(txts: &[String]) -> (u8, String) {
    let spf: Vec<&String> = txts.iter().filter(|t| t.trim().to_lowercase().starts_with("v=spf1")).collect();
    match spf.as_slice() {
        [] => (0, tr("aucun enregistrement SPF : n'importe qui peut prétendre envoyer pour ce domaine", "no SPF record: anyone can claim to send for this domain").into()),
        [one] => {
            let text = one.trim().to_lowercase();
            let lookups = text.split_whitespace().filter(|w| w.trim_start_matches(['+', '-', '~', '?']).starts_with("include:") || w.starts_with("a:") || *w == "a" || *w == "mx" || w.starts_with("mx:") || w.starts_with("exists:") || w.starts_with("redirect=") || w.starts_with("ptr")).count();
            let ending = text.split_whitespace().rev().find(|w| w.ends_with("all") && w.len() <= 4);
            let (score, note) = match ending {
                Some("-all") => (2, tr("politique stricte (-all) : les autres expéditeurs sont refusés", "strict policy (-all): other senders are rejected")),
                Some("~all") => (1, tr("politique souple (~all) : les autres expéditeurs sont seulement suspects ; préférez -all quand tout est répertorié", "soft policy (~all): other senders are only suspicious; prefer -all once everything is listed")),
                Some("?all") => (0, tr("?all : aucune décision, SPF n'a pas d'effet", "?all: no decision, SPF has no effect")),
                Some("+all") | Some("all") => (0, tr("+all : tout le monde est autorisé, SPF est inutile", "+all: everyone is allowed, SPF is useless")),
                _ => (1, tr("pas de règle finale « all » (ou redirection) : politique incomplète", "no final “all” rule (or redirect): incomplete policy")),
            };
            if lookups > 10 {
                return (1, tf!("{note} — mais {lookups} recherches DNS (limite de 10 dépassée : SPF sera ignoré par certains serveurs)", "{note} — but {lookups} DNS lookups (limit of 10 exceeded: SPF will be ignored by some servers)"));
            }
            (score, tf!("{note} ({lookups} recherche(s) DNS sur 10 autorisées)", "{note} ({lookups} DNS lookup(s) out of 10 allowed)"))
        }
        _ => (0, tf!("{} enregistrements SPF : il ne doit y en avoir qu'un, sinon SPF est invalide", "{} SPF records: there must be only one, otherwise SPF is invalid", spf.len())),
    }
}

/// Évalue l'enregistrement DMARC parmi les TXT : note (0 = absent, 1 = simple surveillance ou invalide, 2 = `quarantine` ou `reject`) et explication, avec l'état des rapports.
pub fn analyze_dmarc(txts: &[String]) -> (u8, String) {
    let Some(record) = txts.iter().find(|t| t.trim().to_lowercase().starts_with("v=dmarc1")) else {
        return (0, tr("aucun enregistrement DMARC : les faux courriers ne sont soumis à aucune consigne", "no DMARC record: forged mail is subject to no instruction").into());
    };
    let tag = |name: &str| {
        record.split(';').filter_map(|p| p.split_once('=')).find(|(k, _)| k.trim().eq_ignore_ascii_case(name)).map(|(_, v)| v.trim().to_lowercase())
    };
    let policy = tag("p").unwrap_or_default();
    let reports = if tag("rua").is_some() { tr("rapports agrégés activés", "aggregate reports enabled") } else { tr("pas d'adresse de rapports (rua)", "no report address (rua)") };
    match policy.as_str() {
        "reject" => (2, tf!("p=reject : les faux courriers sont refusés ({reports})", "p=reject: forged mail is rejected ({reports})")),
        "quarantine" => (2, tf!("p=quarantine : les faux courriers vont en spam ({reports}) ; reject est l'étape suivante", "p=quarantine: forged mail goes to spam ({reports}); reject is the next step")),
        "none" => (1, tf!("p=none : simple surveillance, rien n'est bloqué ({reports})", "p=none: monitoring only, nothing is blocked ({reports})")),
        _ => (1, tr("politique p= absente ou invalide", "p= policy missing or invalid").into()),
    }
}

/// Évalue la clé DKIM d'un sélecteur : note (0 = absente ou révoquée, 1 = clé courte, 2 = clé de 2048 bits ou plus) et explication.
pub fn analyze_dkim(txts: &[String]) -> (u8, String) {
    match txts.iter().find(|t| t.to_lowercase().contains("p=")) {
        None => (0, tr("aucune clé trouvée pour ce sélecteur", "no key found for this selector").into()),
        Some(record) => {
            let key = record.split(';').filter_map(|p| p.split_once('=')).find(|(k, _)| k.trim() == "p").map(|(_, v)| v.trim().to_string()).unwrap_or_default();
            if key.is_empty() {
                (0, tr("clé vide : le sélecteur a été révoqué", "empty key: the selector has been revoked").into())
            } else if key.len() < 200 {
                (1, tr("clé courte (probablement 1024 bits ou moins) : passez à 2048 bits", "short key (probably 1024 bits or less): move to 2048 bits").into())
            } else {
                (2, tr("clé publique présente (2048 bits ou plus)", "public key present (2048 bits or more)").into())
            }
        }
    }
}

/// Numéro d'un type d'enregistrement d'après son nom (A, MX, TXT…), sans tenir compte de la casse.
fn type_code(name: &str) -> Option<u16> {
    TYPES.iter().find(|(s, _)| s.eq_ignore_ascii_case(name)).map(|(_, n)| *n)
}

/// Adresse du serveur DNS saisie (IPv4, avec le port 53 par défaut) ; `None` si elle est invalide.
fn parse_server(text: &str) -> Option<SocketAddr> {
    if let Ok(ip) = text.parse::<Ipv4Addr>() {
        return Some(SocketAddr::new(IpAddr::V4(ip), 53));
    }
    text.parse::<SocketAddr>().ok().filter(SocketAddr::is_ipv4)
}

/// Nom de la zone inverse d'une adresse IP (`4.3.2.1.in-addr.arpa` ou `ip6.arpa`), pour retrouver son nom.
pub fn reverse_name(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            format!("{}.{}.{}.{}.in-addr.arpa", o[3], o[2], o[1], o[0])
        }
        IpAddr::V6(v6) => {
            let nibbles: String = v6.octets().iter().flat_map(|b| [b >> 4, b & 15]).rev().map(|n| format!("{n:x}.")).collect();
            format!("{nibbles}ip6.arpa")
        }
    }
}

/// Nettoie la saisie (retire `https://`, le chemin et le point final) et vérifie que c'est un nom de domaine valide.
fn clean_name(text: &str) -> Result<String, String> {
    let name = text.trim().trim_start_matches("https://").trim_start_matches("http://").split('/').next().unwrap_or("").trim_end_matches('.').to_lowercase();
    let valid = !name.is_empty()
        && name.len() <= 253
        && name.split('.').all(|l| !l.is_empty() && l.len() <= 63 && !l.starts_with('-') && !l.ends_with('-') && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'));
    if valid { Ok(name) } else { Err(tr("Saisissez un nom de domaine valide (exemple.com) ou une adresse IP.", "Enter a valid domain name (example.com) or an IP address.").into()) }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub name: String,
    pub kind: u16,
    pub ttl: u32,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    pub rcode: u8,
    pub truncated: bool,
    pub records: Vec<Record>,
}

/// Construit le paquet d'une requête DNS (récursion demandée) pour un nom et un type.
pub fn build_query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
    let mut p = Vec::with_capacity(32 + name.len());
    p.extend_from_slice(&id.to_be_bytes());
    p.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in name.split('.') {
        p.push(label.len() as u8);
        p.extend_from_slice(label.as_bytes());
    }
    p.push(0);
    p.extend_from_slice(&qtype.to_be_bytes());
    p.extend_from_slice(&[0, 1]);
    p
}

/// Lit un nom (avec pointeurs de compression) à partir de `at` ; renvoie le nom et la position suivante.
fn read_name(data: &[u8], mut at: usize) -> Result<(String, usize), ()> {
    let mut labels: Vec<String> = Vec::new();
    let mut next = None;
    for _ in 0..64 {
        let len = *data.get(at).ok_or(())? as usize;
        if len == 0 {
            let end = next.unwrap_or(at + 1);
            return Ok((if labels.is_empty() { ".".into() } else { labels.join(".") }, end));
        }
        if len & 0xc0 == 0xc0 {
            let low = *data.get(at + 1).ok_or(())? as usize;
            next.get_or_insert(at + 2);
            at = ((len & 0x3f) << 8) | low;
            continue;
        }
        labels.push(String::from_utf8_lossy(data.get(at + 1..at + 1 + len).ok_or(())?).into_owned());
        at += 1 + len;
    }
    Err(())
}

/// Décode la valeur d'un enregistrement selon son type (adresse, nom, MX, TXT…) ; erreur si les données sont tronquées.
fn decode(data: &[u8], kind: u16, at: usize, len: usize) -> Result<String, ()> {
    let r = data.get(at..at + len).ok_or(())?;
    Ok(match kind {
        1 if len == 4 => Ipv4Addr::new(r[0], r[1], r[2], r[3]).to_string(),
        28 if len == 16 => {
            let mut o = [0u8; 16];
            o.copy_from_slice(r);
            std::net::Ipv6Addr::from(o).to_string()
        }
        2 | 5 | 12 => read_name(data, at)?.0,
        15 if len >= 3 => format!("{} {}", u16::from_be_bytes([r[0], r[1]]), read_name(data, at + 2)?.0),
        16 => {
            let mut parts = Vec::new();
            let mut i = 0;
            while i < r.len() {
                let n = r[i] as usize;
                parts.push(String::from_utf8_lossy(r.get(i + 1..i + 1 + n).ok_or(())?).into_owned());
                i += 1 + n;
            }
            parts.concat()
        }
        6 => {
            let (m, p) = read_name(data, at)?;
            let (rn, p) = read_name(data, p)?;
            let n = data.get(p..p + 20).ok_or(())?;
            let v = |i: usize| u32::from_be_bytes([n[i], n[i + 1], n[i + 2], n[i + 3]]);
            tf!("{m} {rn} série {} rafraîchissement {} s, nouvel essai {} s, expiration {} s, durée négative {} s", "{m} {rn} serial {} refresh {} s, retry {} s, expire {} s, negative TTL {} s", v(0), v(4), v(8), v(12), v(16))
        }
        257 if len >= 2 => {
            let tl = r[1] as usize;
            format!("{} {} \"{}\"", r[0], String::from_utf8_lossy(r.get(2..2 + tl).ok_or(())?), String::from_utf8_lossy(r.get(2 + tl..).ok_or(())?))
        }
        _ => tf!("({len} octets)", "({len} bytes)"),
    })
}

/// Décode une réponse DNS : vérifie l'identifiant, saute les questions et lit les enregistrements ; erreur si elle est invalide.
pub fn parse_response(data: &[u8], id: u16) -> Result<Response, ()> {
    if data.len() < 12 || data[0..2] != id.to_be_bytes() || data[2] & 0x80 == 0 {
        return Err(());
    }
    let questions = u16::from_be_bytes([data[4], data[5]]) as usize;
    let answers = u16::from_be_bytes([data[6], data[7]]) as usize;
    let mut at = 12;
    for _ in 0..questions {
        at = read_name(data, at)?.1 + 4;
    }
    let mut records = Vec::new();
    for _ in 0..answers {
        let (name, p) = read_name(data, at)?;
        let h = data.get(p..p + 10).ok_or(())?;
        let kind = u16::from_be_bytes([h[0], h[1]]);
        let ttl = u32::from_be_bytes([h[4], h[5], h[6], h[7]]);
        let len = u16::from_be_bytes([h[8], h[9]]) as usize;
        records.push(Record { name, kind, ttl, value: decode(data, kind, p + 10, len)? });
        at = p + 10 + len;
    }
    Ok(Response { rcode: data[3] & 15, truncated: data[2] & 2 != 0, records })
}

/// Envoie une requête en UDP et mesure le temps de réponse ; bascule en TCP si la réponse est tronquée.
pub(crate) fn exchange(server: SocketAddr, name: &str, qtype: u16, timeout: Duration) -> Result<(Response, Duration), String> {
    let id = (std::process::id() as u16) ^ (Instant::now().elapsed().subsec_nanos() as u16) ^ qtype ^ 0x3c3c;
    let packet = build_query(id, name, qtype);
    let socket = UdpSocket::bind("0.0.0.0:0").map_err(|e| e.to_string())?;
    socket.set_read_timeout(Some(timeout)).ok();
    let start = Instant::now();
    socket.send_to(&packet, server).map_err(|e| e.to_string())?;
    let mut buf = [0u8; 4096];
    loop {
        match socket.recv_from(&mut buf) {
            Ok((n, from)) if from.ip() == server.ip() => {
                if let Ok(resp) = parse_response(&buf[..n], id) {
                    if resp.truncated {
                        return tcp_exchange(server, &packet, id, timeout).map(|r| (r, start.elapsed()));
                    }
                    return Ok((resp, start.elapsed()));
                }
            }
            Ok(_) => {}
            Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => return Err(tr("pas de réponse (délai dépassé)", "no reply (timed out)").into()),
            Err(e) => return Err(e.to_string()),
        }
    }
}

/// Rejoue la requête en TCP (précédée de sa longueur), quand la réponse UDP était tronquée.
fn tcp_exchange(server: SocketAddr, packet: &[u8], id: u16, timeout: Duration) -> Result<Response, String> {
    let mut stream = TcpStream::connect_timeout(&server, timeout).map_err(|e| tf!("réponse tronquée et connexion TCP impossible : {e}", "truncated reply and TCP connection impossible: {e}"))?;
    stream.set_read_timeout(Some(timeout)).ok();
    let mut framed = (packet.len() as u16).to_be_bytes().to_vec();
    framed.extend_from_slice(packet);
    stream.write_all(&framed).map_err(|e| e.to_string())?;
    let mut len = [0u8; 2];
    stream.read_exact(&mut len).map_err(|e| e.to_string())?;
    let mut body = vec![0u8; u16::from_be_bytes(len) as usize];
    stream.read_exact(&mut body).map_err(|e| e.to_string())?;
    parse_response(&body, id).map_err(|()| tr("réponse TCP illisible", "unreadable TCP reply").into())
}

/// Explication en français du code de réponse DNS (NXDOMAIN, SERVFAIL, refus…).
fn rcode_text(rcode: u8) -> &'static str {
    match rcode {
        0 => tr("Réponse normale", "Normal reply"),
        2 => tr("Erreur du serveur (SERVFAIL)", "Server error (SERVFAIL)"),
        3 => tr("Nom inexistant (NXDOMAIN)", "Name does not exist (NXDOMAIN)"),
        5 => tr("Requête refusée par le serveur", "Request refused by the server"),
        _ => tr("Réponse d'erreur", "Error reply"),
    }
}

/// Interroge un serveur DNS pour chaque type demandé, en parallèle, et présente les enregistrements, les temps de réponse et les erreurs.
pub fn lookup(server: SocketAddr, label: &str, name: &str, kinds: &[u16], timeout: Duration) -> Output {
    let results: Vec<(u16, Exchange)> =
        thread::scope(|s| {
            let handles: Vec<_> = kinds.iter().map(|k| (*k, s.spawn(move || exchange(server, name, *k, timeout)))).collect();
            handles.into_iter().map(|(k, h)| (k, h.join().unwrap_or(Err(tr("erreur interne", "internal error").into())))).collect()
        });
    let mut grid = Grid::new(&[tr("Type", "Type"), tr("Nom", "Name"), tr("Durée de vie (s)", "Time to live (s)"), tr("Valeur", "Value")]);
    let mut notes = Vec::new();
    let mut total = 0;
    let mut slowest = Duration::ZERO;
    for (kind, result) in &results {
        match result {
            Err(e) => notes.push(tf!("{} : {e}", "{}: {e}", type_name(*kind))),
            Ok((resp, took)) => {
                slowest = slowest.max(*took);
                if resp.rcode != 0 {
                    notes.push(tf!("{} : {}", "{}: {}", type_name(*kind), rcode_text(resp.rcode)));
                }
                for r in &resp.records {
                    total += 1;
                    grid.push(vec![type_name(r.kind), r.name.clone(), r.ttl.to_string(), r.value.clone()]);
                }
            }
        }
    }
    let mut out = Output::table(vec![
        (tr("Nom interrogé", "Name queried").to_string(), name.to_string()),
        (tr("Serveur", "Server").into(), format!("{label} ({})", server.ip())),
        (tr("Enregistrements trouvés", "Records found").into(), total.to_string()),
        (tr("Temps de réponse", "Response time").into(), format!("{} ms", slowest.as_millis().max(1))),
    ]);
    if total > 0 {
        out = out.with_grid(grid);
    }
    if total == 0 && notes.is_empty() {
        notes.push(tr("Aucun enregistrement de ce type pour ce nom.", "No record of this type for this name.").into());
    }
    if !notes.is_empty() {
        out = out.with_text(notes.join("\n"));
    }
    out
}

/// Pose la même question à tous les serveurs et met en évidence les désaccords.
pub fn compare(servers: &[(String, SocketAddr)], name: &str, qtype: u16, timeout: Duration) -> Output {
    let answers: Vec<Exchange> = thread::scope(|s| {
        let handles: Vec<_> = servers.iter().map(|(_, a)| s.spawn(move || exchange(*a, name, qtype, timeout))).collect();
        handles.into_iter().map(|h| h.join().unwrap_or(Err(tr("erreur interne", "internal error").into()))).collect()
    });
    let mut grid = Grid::new(&[tr("Serveur", "Server"), tr("Adresse", "Address"), tr("État", "Status"), tr("Temps", "Time"), tr("Réponse", "Reply")]);
    let mut sets: Vec<Vec<String>> = Vec::new();
    for ((label, addr), res) in servers.iter().zip(&answers) {
        match res {
            Ok((r, t)) => {
                let mut values: Vec<String> = r.records.iter().filter(|x| x.kind == qtype).map(|x| x.value.clone()).collect();
                values.sort();
                let state = if r.rcode != 0 { rcode_text(r.rcode).to_string() } else if values.is_empty() { tr("Répond sans enregistrement", "Responds without a record").into() } else { tr("Répond", "Responds").into() };
                grid.push(vec![label.clone(), addr.ip().to_string(), state, format!("{} ms", t.as_millis().max(1)), if values.is_empty() { "—".into() } else { values.join(" | ") }]);
                if r.rcode == 0 {
                    sets.push(values);
                }
            }
            Err(e) => grid.push(vec![label.clone(), addr.ip().to_string(), tr("Pas de réponse", "No reply").into(), "—".into(), e.clone()]),
        }
    }
    let distinct = {
        let mut u = sets.clone();
        u.sort();
        u.dedup();
        u.len()
    };
    let verdict = match (sets.len(), distinct) {
        (0, _) => tr("Aucun serveur n'a répondu.", "No server answered.").to_string(),
        (_, 1) => tr("Tous les serveurs qui répondent donnent le même résultat : la modification est visible partout (ou n'a pas changé).", "All the servers that answer give the same result: the change is visible everywhere (or has not changed).").into(),
        _ => tr("Les serveurs ne donnent pas tous la même réponse : une modification DNS est encore en cours de propagation (durée de vie du cache), ou certains serveurs filtrent ce nom.", "The servers do not all give the same answer: a DNS change is still propagating (cache lifetime), or some servers filter this name.").into(),
    };
    Output::table(vec![(tr("Nom interrogé", "Name queried"), name.to_string()), (tr("Type", "Type"), type_name(qtype)), (tr("Serveurs interrogés", "Servers queried"), servers.len().to_string()), (tr("Réponses différentes", "Different answers"), if sets.len() > 1 { distinct.to_string() } else { "—".into() })])
        .with_grid(grid)
        .with_text(verdict)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rr(kind: u16, ttl: u32, rdata: &[u8]) -> Vec<u8> {
        let mut v = vec![0xc0, 0x0c];
        v.extend_from_slice(&kind.to_be_bytes());
        v.extend_from_slice(&[0, 1]);
        v.extend_from_slice(&ttl.to_be_bytes());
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

    /// Faux serveur : répond avec les enregistrements fournis (type demandé → octets de RR), `rcode` donné.
    fn fake(rrs: Vec<(u16, Vec<Vec<u8>>)>, rcode: u8, truncate: bool) -> SocketAddr {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = socket.local_addr().unwrap();
        thread::spawn(move || {
            let mut buf = [0u8; 512];
            while let Ok((n, from)) = socket.recv_from(&mut buf) {
                let q = &buf[..n];
                let qtype = u16::from_be_bytes([q[n - 4], q[n - 3]]);
                let mut reply = q.to_vec();
                reply[2] = if truncate { 0x83 } else { 0x81 };
                reply[3] = 0x80 | rcode;
                let list: Vec<&Vec<u8>> = rrs.iter().filter(|(k, _)| *k == qtype).flat_map(|(_, v)| v.iter()).collect();
                let list = if truncate { vec![] } else { list };
                reply[6..8].copy_from_slice(&(list.len() as u16).to_be_bytes());
                for r in list {
                    reply.extend_from_slice(r);
                }
                let _ = socket.send_to(&reply, from);
            }
        });
        addr
    }

    #[test]
    fn every_common_record_type_is_decoded() {
        let mut mx = 10u16.to_be_bytes().to_vec();
        mx.extend_from_slice(&name_bytes("mail.exemple.fr"));
        let mut soa = name_bytes("ns1.exemple.fr");
        soa.extend_from_slice(&name_bytes("admin.exemple.fr"));
        for n in [2026120701u32, 7200, 900, 1209600, 300] {
            soa.extend_from_slice(&n.to_be_bytes());
        }
        let mut txt = vec![11];
        txt.extend_from_slice(b"v=spf1 -all");
        txt.push(3);
        txt.extend_from_slice(b"abc");
        let mut caa = vec![0, 5];
        caa.extend_from_slice(b"issue");
        caa.extend_from_slice(b"letsencrypt.org");
        let v6: [u8; 16] = "2001:db8::1".parse::<std::net::Ipv6Addr>().unwrap().octets();
        let server = fake(
            vec![
                (1, vec![rr(1, 300, &[93, 184, 216, 34])]),
                (28, vec![rr(28, 60, &v6)]),
                (15, vec![rr(15, 3600, &mx)]),
                (2, vec![rr(2, 86400, &name_bytes("ns1.exemple.fr")), rr(2, 86400, &name_bytes("ns2.exemple.fr"))]),
                (16, vec![rr(16, 120, &txt)]),
                (6, vec![rr(6, 900, &soa)]),
                (257, vec![rr(257, 600, &caa)]),
            ],
            0,
            false,
        );
        let out = lookup(server, "Test", "exemple.fr", &[1, 28, 15, 2, 16, 6, 257], Duration::from_secs(2));
        let g = out.grid.unwrap();
        let find = |t: &str| g.rows.iter().filter(|r| r[0] == t).map(|r| r[3].clone()).collect::<Vec<_>>();
        assert_eq!(find("A"), ["93.184.216.34"]);
        assert_eq!(find("AAAA"), ["2001:db8::1"]);
        assert_eq!(find("MX"), ["10 mail.exemple.fr"]);
        assert_eq!(find("NS").len(), 2);
        assert_eq!(find("TXT"), ["v=spf1 -allabc"]);
        assert!(find("SOA")[0].starts_with("ns1.exemple.fr admin.exemple.fr série 2026120701"));
        assert_eq!(find("CAA"), ["0 issue \"letsencrypt.org\""]);
        assert_eq!(out.table[2].value, "8");
        let ttl = g.rows.iter().find(|r| r[0] == "MX").unwrap()[2].clone();
        assert_eq!(ttl, "3600");
    }

    #[test]
    fn errors_and_empty_answers_are_explained() {
        let nx = fake(vec![], 3, false);
        assert!(lookup(nx, "T", "inconnu.test", &[1], Duration::from_secs(2)).text.contains("NXDOMAIN"));
        let empty = fake(vec![], 0, false);
        assert!(lookup(empty, "T", "x.test", &[16], Duration::from_secs(2)).text.contains("Aucun enregistrement"));
        let silent = UdpSocket::bind("127.0.0.1:0").unwrap();
        let out = lookup(silent.local_addr().unwrap(), "T", "x.test", &[1], Duration::from_millis(300));
        assert!(out.text.contains("pas de réponse"));
    }

    #[test]
    fn truncated_udp_answers_are_retried_over_tcp() {
        // Serveur UDP qui tronque ; serveur TCP sur le même port qui répond en entier. Le port libre côté UDP peut être
        // interdit côté TCP (plages réservées de Windows, port déjà pris). Windows propose des ports qui se suivent : cinquante
        // essais peuvent tomber dans la même plage réservée. On va donc ensuite voir ailleurs, à grands pas.
        let (udp, tcp) = std::iter::repeat_n(0u16, 20)
            .chain((20_000..60_000).step_by(97))
            .find_map(|port| {
                let udp = UdpSocket::bind(("127.0.0.1", port)).ok()?;
                let tcp = std::net::TcpListener::bind(udp.local_addr().ok()?).ok()?;
                Some((udp, tcp))
            })
            .expect("aucun port libre en UDP et en TCP à la fois");
        let addr = udp.local_addr().unwrap();
        thread::spawn(move || {
            let mut buf = [0u8; 512];
            if let Ok((n, from)) = udp.recv_from(&mut buf) {
                let mut r = buf[..n].to_vec();
                r[2] = 0x83;
                r[3] = 0x80;
                let _ = udp.send_to(&r, from);
            }
        });
        thread::spawn(move || {
            if let Ok((mut s, _)) = tcp.accept() {
                let mut len = [0u8; 2];
                s.read_exact(&mut len).unwrap();
                let mut q = vec![0u8; u16::from_be_bytes(len) as usize];
                s.read_exact(&mut q).unwrap();
                q[2] = 0x81;
                q[3] = 0x80;
                q[6..8].copy_from_slice(&1u16.to_be_bytes());
                q.extend_from_slice(&rr(1, 30, &[10, 9, 8, 7]));
                s.write_all(&(q.len() as u16).to_be_bytes()).unwrap();
                s.write_all(&q).unwrap();
            }
        });
        let out = lookup(addr, "T", "gros.test", &[1], Duration::from_secs(2));
        assert_eq!(out.grid.unwrap().rows[0][3], "10.9.8.7");
    }

    #[test]
    fn comparison_spots_disagreement() {
        let a = fake(vec![(1, vec![rr(1, 60, &[1, 1, 1, 1])])], 0, false);
        let b = fake(vec![(1, vec![rr(1, 60, &[2, 2, 2, 2])])], 0, false);
        let c = fake(vec![(1, vec![rr(1, 60, &[1, 1, 1, 1])])], 0, false);
        let out = compare(&[("A".into(), a), ("B".into(), b), ("C".into(), c)], "x.test", 1, Duration::from_secs(2));
        assert_eq!(out.table[3].value, "2");
        assert!(out.text.contains("propagation"));
        let same = compare(&[("A".into(), a), ("C".into(), c)], "x.test", 1, Duration::from_secs(2));
        assert!(same.text.contains("même résultat"));
        let g = same.grid.unwrap();
        assert_eq!(g.rows[0][4], "1.1.1.1");
    }

    #[test]
    fn reverse_names_and_validation() {
        assert_eq!(reverse_name("8.8.4.4".parse().unwrap()), "4.4.8.8.in-addr.arpa");
        assert!(reverse_name("2001:db8::1".parse().unwrap()).starts_with("1.0.0.0.0.0.0.0"));
        assert!(reverse_name("2001:db8::1".parse().unwrap()).ends_with("8.b.d.0.1.0.0.2.ip6.arpa"));
        assert!(clean_name("https://Exemple.FR/page").unwrap() == "exemple.fr");
        assert!(clean_name("a b").is_err() && clean_name("").is_err() && clean_name("-a.fr").is_err());
        assert!(parse_response(&[1, 2], 1).is_err());
    }

    #[test]
    fn compressed_pointer_loops_do_not_hang() {
        let mut data = vec![0u8; 12];
        data[2] = 0x81;
        data[5] = 1;
        data.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1]);
        assert!(parse_response(&data, 0).is_err());
    }

    #[test]
    fn spf_dmarc_dkim_and_mx_are_judged() {
        let s = |t: &str| vec![t.to_string()];
        assert_eq!(analyze_spf(&s("v=spf1 include:_spf.google.com -all")).0, 2);
        assert_eq!(analyze_spf(&s("v=spf1 mx ~all")).0, 1);
        assert_eq!(analyze_spf(&s("v=spf1 +all")).0, 0);
        assert_eq!(analyze_spf(&[]).0, 0);
        assert_eq!(analyze_spf(&["v=spf1 -all".into(), "v=spf1 ~all".into()]).0, 0);
        let many = format!("v=spf1 {} -all", (0..11).map(|i| format!("include:a{i}.fr")).collect::<Vec<_>>().join(" "));
        assert!(analyze_spf(&s(&many)).1.contains("limite de 10"));
        assert_eq!(analyze_dmarc(&s("v=DMARC1; p=reject; rua=mailto:a@b.fr")).0, 2);
        assert_eq!(analyze_dmarc(&s("v=DMARC1; p=none")).0, 1);
        assert_eq!(analyze_dmarc(&s("autre")).0, 0);
        assert_eq!(analyze_dkim(&s("v=DKIM1; k=rsa; p=")).0, 0);
        assert_eq!(analyze_dkim(&s(&format!("v=DKIM1; p={}", "A".repeat(300)))).0, 2);
        assert_eq!(analyze_dkim(&s("v=DKIM1; p=MIGfMA0GCSq")).0, 1);
        assert_eq!(analyze_mx(&[]).0, 0);
        assert_eq!(analyze_mx(&["10 a.fr".into(), "20 b.fr".into()]).0, 2);
        assert_eq!(analyze_mx(&["10 a.fr".into()]).0, 1);
    }

    #[test]
    fn the_mail_check_reports_a_score_from_a_fake_server() {
        let mut mx = 10u16.to_be_bytes().to_vec();
        mx.extend_from_slice(&name_bytes("mail.exemple.fr"));
        let txt = |s: &str| {
            let mut v = vec![s.len() as u8];
            v.extend_from_slice(s.as_bytes());
            v
        };
        let server = fake(
            vec![
                (15, vec![rr(15, 300, &mx)]),
                (16, vec![rr(16, 300, &txt("v=spf1 mx -all")), rr(16, 300, &txt("v=DMARC1; p=reject"))]),
            ],
            0,
            false,
        );
        let out = mail_check(server, "exemple.fr", "", Duration::from_secs(2));
        let grid = out.grid.unwrap();
        assert_eq!(grid.rows.len(), 3);
        assert_eq!(grid.rows[1][1], "Bon");
        assert_eq!(grid.rows[2][1], "Bon");
        assert!(out.table.iter().any(|e| e.label == "Score courrier" && e.value.starts_with("83")));
    }

    #[test]
    fn mail_analysis_follows_the_language() {
        multitool_core::with_lang(multitool_core::Lang::En, || {
            let (score, text) = analyze_spf(&["v=spf1 include:_spf.example.com -all".to_string()]);
            assert_eq!(score, 2);
            assert!(text.contains("strict policy (-all)"), "{text}");
            assert!(analyze_dmarc(&[]).1.contains("no DMARC record"));
            assert!(analyze_mx(&[]).1.contains("no mail server"));
        });
        assert!(analyze_mx(&[]).1.contains("aucun serveur de messagerie"));
    }

}
