//! « Test DNS » : demande la même adresse à plusieurs serveurs DNS et compare réponses et temps.
//! La requête DNS (UDP, enregistrement A) est écrite à la main : aucune dépendance, aucun droit spécial.

use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
use std::thread;
use std::time::{Duration, Instant};

use multitool_core::i18n::tr;
use multitool_core::tf;
use multitool_core::{Field, Grid, Input, Output, Utility, UtilityError, UtilityInfo};
use serde_json::json;

use super::connection_info::dns_servers;

pub struct DnsTest;

const PUBLIC_SERVERS: [(&str, Ipv4Addr); 4] = [
    ("Cloudflare", Ipv4Addr::new(1, 1, 1, 1)),
    ("Google", Ipv4Addr::new(8, 8, 8, 8)),
    ("Quad9", Ipv4Addr::new(9, 9, 9, 9)),
    ("OpenDNS", Ipv4Addr::new(208, 67, 222, 222)),
];

const TIMEOUT: Duration = Duration::from_millis(2500);

impl Utility for DnsTest {
    fn info(&self) -> UtilityInfo {
        UtilityInfo::new(
            "dns_test",
            tr("Test DNS", "DNS test"),
            tr("Compare la réponse, la vitesse et la fiabilité de plusieurs serveurs DNS (noms inexistants détournés, DNSSEC, DNS chiffré) : utile pour vérifier un Pi-hole ou une box.", "Compares the response, speed and reliability of several DNS servers (hijacked non-existent names, DNSSEC, encrypted DNS): useful to check a Pi-hole or a router."),
            "Réseau",
        ).watchable().order(20)
    }

    fn fields(&self) -> Vec<Field> {
        vec![
            Field::text("name", tr("Nom de site à résoudre", "Site name to resolve"))
                .default_value(json!("wikipedia.org"))
                .placeholder(tr("exemple.com", "example.com")),
            Field::text("custom", tr("Autre serveur DNS", "Another DNS server"))
                .placeholder(tr("Adresse de votre Pi-hole, ex. 192.168.1.20", "Address of your Pi-hole, e.g. 192.168.1.20"))
                .optional(),
            Field::checkbox("system", tr("Inclure les serveurs DNS de cette machine", "Include this machine's DNS servers"))
                .default_value(json!(true)),
        ]
    }

    fn run(&self, input: &Input) -> Result<Output, UtilityError> {
        let name = clean_name(&input.string("name"))?;
        let mut servers: Vec<(String, SocketAddr)> = Vec::new();
        let custom = input.string("custom");
        if !custom.trim().is_empty() {
            let address = parse_server(custom.trim()).ok_or_else(|| {
                UtilityError::InvalidInput(
                    tr("Le serveur DNS doit être une adresse IPv4, par exemple 192.168.1.20.", "The DNS server must be an IPv4 address, for example 192.168.1.20.").into(),
                )
            })?;
            servers.push((tr("Votre serveur", "Your server").into(), address));
        }
        if input.bool("system") {
            for ip in dns_servers() {
                servers.push((tr("Cette machine", "This machine").into(), SocketAddr::new(IpAddr::V4(ip), 53)));
            }
        }
        for (label, ip) in PUBLIC_SERVERS {
            servers.push((label.into(), SocketAddr::new(IpAddr::V4(ip), 53)));
        }
        servers.dedup_by(|a, b| a.1 == b.1);

        let results: Vec<(Reply, Extras)> = thread::scope(|scope| {
            let handles: Vec<_> = servers
                .iter()
                .map(|(_, address)| {
                    scope.spawn(|| {
                        let reply = query(*address, &name, TIMEOUT);
                        let extras = if matches!(reply, Reply::Timeout | Reply::Failed(_)) {
                            Extras::default()
                        } else {
                            extras_for(*address)
                        };
                        (reply, extras)
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|h| h.join().unwrap_or((Reply::Failed(tr("erreur interne", "internal error").into()), Extras::default())))
                .collect()
        });

        let mut grid = Grid::new(&[
            tr("Serveur", "Server"),
            tr("Adresse", "Address"),
            tr("État", "State"),
            tr("Temps", "Time"),
            tr("Réponse", "Reply"),
            tr("Noms inexistants", "Non-existent names"),
            "DNSSEC",
            tr("DNSSEC (signature invalide)", "DNSSEC (invalid signature)"),
            tr("DNS chiffré (DoT)", "Encrypted DNS (DoT)"),
            tr("DNS sur HTTPS (DoH)", "DNS over HTTPS (DoH)"),
        ]);
        let (mut answering, mut blocked, mut hijacking) = (0, 0, 0);
        for ((label, address), (reply, extras)) in servers.iter().zip(&results) {
            let (state, time, answer) = describe(reply);
            if matches!(reply, Reply::Answer { .. }) {
                answering += 1;
            }
            if ["Bloqué", "Blocked"].iter().any(|word| state.starts_with(word)) {
                blocked += 1;
            }
            if ["Détourné", "Hijacked"].iter().any(|word| extras.hijack.starts_with(word)) {
                hijacking += 1;
            }
            grid.push(vec![
                label.clone(),
                address.ip().to_string(),
                state,
                time,
                answer,
                extras.hijack.clone(),
                extras.dnssec.clone(),
                extras.dnssec_enforced.clone(),
                extras.dot.clone(),
                extras.doh.clone(),
            ]);
        }
        let mut text = String::new();
        if blocked > 0 {
            text.push_str(tr("« Bloqué » : le serveur répond 0.0.0.0 ou « introuvable » alors que d'autres trouvent le site, ce qui est typique d'un Pi-hole ou d'un contrôle parental.\n", "“Blocked”: the server answers 0.0.0.0 or “not found” while others find the site, which is typical of a Pi-hole or parental controls.\n"));
        }
        if hijacking > 0 {
            text.push_str(tr("« Détourné » : ce serveur renvoie une adresse pour un nom qui n'existe pas (souvent une page de publicité ou de recherche de votre fournisseur). Un DNS public fiable répond « introuvable ».\n", "“Hijacked”: this server returns an address for a name that does not exist (often an advertising or search page from your provider). A reliable public DNS answers “not found”.\n"));
        }
        text.push_str(tr("DNSSEC « vérifié » : le serveur contrôle les signatures des noms de domaine (protection contre les fausses réponses). « Signature invalide » : on demande un domaine dont la signature est volontairement fausse (dnssec-failed.org) ; un serveur qui protège refuse de répondre (« Protège »), un serveur qui répond ne vérifie rien. DoT et DoH : le serveur accepte aussi les requêtes chiffrées (port 853, ou HTTPS pour les grands DNS publics).\n", "DNSSEC “verified”: the server checks the signatures of domain names (protection against forged answers). “Invalid signature”: a domain whose signature is deliberately wrong is requested (dnssec-failed.org); a server that protects refuses to answer (“Protects”), a server that answers checks nothing. DoT and DoH: the server also accepts encrypted requests (port 853, or HTTPS for the big public DNS services).\n"));
        text.push_str(tr("Les temps comprennent un aller-retour réseau : comparez-les entre eux plutôt qu'à une valeur absolue.", "Times include a network round trip: compare them with each other rather than with an absolute value."));
        Ok(Output::table(vec![
            (tr("Nom testé", "Name tested"), name),
            (tr("Serveurs interrogés", "Servers queried"), servers.len().to_string()),
            (tr("Ont répondu", "Answered"), answering.to_string()),
        ])
        .with_grid(grid)
        .with_text(text))
    }
}

/// Mesures complémentaires faites sur chaque serveur.
#[derive(Default)]
struct Extras {
    hijack: String,
    dnssec: String,
    dnssec_enforced: String,
    dot: String,
    doh: String,
}

/// Contrôles complémentaires d'un serveur DNS : détournement des noms inexistants, DNSSEC (validation et protection), DNS sur HTTPS et sur TLS.
fn extras_for(server: SocketAddr) -> Extras {
    let random = format!("mt-{:x}-introuvable.com", rand_seed());
    let hijack = match query(server, &random, TIMEOUT) {
        Reply::NotFound { .. } => tr("Correct (introuvable)", "Correct (not found)").to_string(),
        Reply::Answer { ips, .. } if ips.is_empty() || ips.iter().all(Ipv4Addr::is_unspecified) => {
            tr("Correct (aucune adresse)", "Correct (no address)").to_string()
        }
        Reply::Answer { ips, .. } => tf!("Détourné vers {}", "Hijacked to {}", ips[0]),
        _ => "—".to_string(),
    };
    let dnssec = match probe_dnssec(server, "cloudflare.com", TIMEOUT) {
        Some(true) => tr("Vérifié", "Verified"),
        Some(false) => tr("Non vérifié", "Not verified"),
        None => "—",
    }
    .to_string();
    let dnssec_enforced = match probe_dnssec_enforcement(server, "dnssec-failed.org", TIMEOUT) {
        Some(true) => tr("Protège (refuse les signatures fausses)", "Protects (refuses forged signatures)"),
        Some(false) => tr("Ne protège pas (répond malgré une signature fausse)", "Does not protect (answers despite a forged signature)"),
        None => "—",
    }
    .to_string();
    let doh = match doh_endpoint(server.ip()) {
        Some(url) => {
            if doh_probe(url, "wikipedia.org") {
                tr("Disponible", "Available")
            } else {
                tr("Injoignable", "Unreachable")
            }
        }
        None => "—",
    }
    .to_string();
    let mut dot_addr = server;
    dot_addr.set_port(853);
    let dot = if TcpStream::connect_timeout(&dot_addr, Duration::from_millis(1200)).is_ok() {
        tr("Disponible", "Available")
    } else {
        tr("Non", "No")
    }
    .to_string();
    Extras { hijack, dnssec, dnssec_enforced, dot, doh }
}

/// Nombre pseudo-aléatoire tiré de l'heure et du processus, pour fabriquer un nom de domaine inexistant.
fn rand_seed() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos() as u64);
    nanos ^ (u64::from(std::process::id()) << 32)
}

/// Envoie `packet` à `server` et renvoie la première réponse valide (même identifiant) ; `None` sans réponse.
fn exchange(server: SocketAddr, packet: &[u8], id: u16, timeout: Duration) -> Option<Vec<u8>> {
    let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.set_read_timeout(Some(timeout)).ok()?;
    socket.send_to(packet, server).ok()?;
    let mut buffer = [0u8; 1500];
    loop {
        let (length, from) = socket.recv_from(&mut buffer).ok()?;
        if from.ip() == server.ip() && parse_response(&buffer[..length], id).is_ok() {
            return Some(buffer[..length].to_vec());
        }
    }
}

/// Demande `name` avec l'option DNSSEC (bit DO) : `Some(true)` si le serveur a validé la réponse (drapeau AD).
pub fn probe_dnssec(server: SocketAddr, name: &str, timeout: Duration) -> Option<bool> {
    let id = (rand_seed() as u16) ^ 0x3c3c;
    let reply = exchange(server, &build_query_dnssec(id, name), id, timeout)?;
    Some(authenticated_data(&reply))
}

/// Le serveur refuse-t-il un domaine à la signature volontairement fausse ?
/// `Some(true)` : réponse « échec serveur » (SERVFAIL), il valide ; `Some(false)` : il donne une adresse malgré tout.
pub fn probe_dnssec_enforcement(server: SocketAddr, name: &str, timeout: Duration) -> Option<bool> {
    let id = (rand_seed() as u16) ^ 0x6b6b;
    let reply = exchange(server, &build_query(id, name), id, timeout)?;
    enforcement_verdict(&reply, id)
}

/// Lit la réponse à la question précédente : SERVFAIL = protège, adresse reçue = ne protège pas.
fn enforcement_verdict(reply: &[u8], id: u16) -> Option<bool> {
    match parse_response(reply, id) {
        Ok((2, _)) => Some(true),
        Ok((0, ips)) if !ips.is_empty() => Some(false),
        _ => None,
    }
}

/// Adresse DoH (RFC 8484) des grands DNS publics, d'après l'adresse du serveur ; `None` pour les autres.
fn doh_endpoint(ip: IpAddr) -> Option<&'static str> {
    match ip.to_string().as_str() {
        "1.1.1.1" => Some("https://cloudflare-dns.com/dns-query"),
        "8.8.8.8" => Some("https://dns.google/dns-query"),
        "9.9.9.9" => Some("https://dns.quad9.net/dns-query"),
        "208.67.222.222" => Some("https://doh.opendns.com/dns-query"),
        _ => None,
    }
}

/// Une requête DNS sur HTTPS (méthode GET, `?dns=` en base64url) : `true` si la réponse est un paquet DNS valide.
pub fn doh_probe(endpoint: &str, name: &str) -> bool {
    let id = 0;
    let query = crate::modules::encoding_toolbox::b64_encode(&build_query(id, name), true);
    let config = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .timeout_global(Some(Duration::from_secs(4)))
        .build();
    let agent = ureq::Agent::new_with_config(config);
    let Ok(mut response) = agent
        .get(&format!("{endpoint}?dns={query}"))
        .header("Accept", "application/dns-message")
        .call()
    else {
        return false;
    };
    if response.status().as_u16() != 200 {
        return false;
    }
    let Ok(body) = response.body_mut().with_config().limit(4096).read_to_vec() else {
        return false;
    };
    parse_response(&body, id).is_ok_and(|(code, _)| code == 0)
}

/// Drapeau AD (« authenticated data ») d'une réponse DNS.
pub fn authenticated_data(data: &[u8]) -> bool {
    data.len() > 3 && data[3] & 0x20 != 0
}

/// Requête A avec un enregistrement OPT (EDNS0) demandant les signatures DNSSEC.
pub fn build_query_dnssec(id: u16, name: &str) -> Vec<u8> {
    let mut packet = build_query(id, name);
    packet[10..12].copy_from_slice(&[0, 1]); // un enregistrement additionnel
    packet.extend_from_slice(&[0, 0, 41, 0x10, 0, 0, 0, 0x80, 0, 0, 0]); // OPT, 4096 octets, bit DO
    packet
}

/// État, temps de réponse et adresses (ou raison de l'échec) d'une réponse DNS, en texte pour le tableau.
fn describe(reply: &Reply) -> (String, String, String) {
    match reply {
        Reply::Answer { ips, elapsed } => {
            let time = format!("{} ms", elapsed.as_millis().max(1));
            if ips.is_empty() {
                (tr("Répond sans adresse", "Answers without an address").into(), time, "—".into())
            } else if ips.iter().all(Ipv4Addr::is_unspecified) {
                (tr("Bloqué (0.0.0.0)", "Blocked (0.0.0.0)").into(), time, "0.0.0.0".into())
            } else {
                let list = ips.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ");
                (tr("Répond", "Responds").into(), time, list)
            }
        }
        Reply::NotFound { elapsed } => (
            tr("Bloqué ou introuvable", "Blocked or not found").into(),
            format!("{} ms", elapsed.as_millis().max(1)),
            tr("nom inconnu (NXDOMAIN)", "unknown name (NXDOMAIN)").into(),
        ),
        Reply::Timeout => (tr("Pas de réponse", "No reply").into(), "—".into(), tr("délai dépassé", "timed out").into()),
        Reply::Failed(reason) => (tr("Erreur", "Error").into(), "—".into(), reason.clone()),
    }
}

/// Accepte `192.168.1.20` ou `192.168.1.20:5353`.
fn parse_server(text: &str) -> Option<SocketAddr> {
    if let Ok(ip) = text.parse::<Ipv4Addr>() {
        return Some(SocketAddr::new(IpAddr::V4(ip), 53));
    }
    match text.parse::<SocketAddr>() {
        Ok(address) if address.is_ipv4() => Some(address),
        _ => None,
    }
}

/// Nettoie le nom saisi (retire `https://` et le chemin) et vérifie qu'il est valide.
fn clean_name(text: &str) -> Result<String, UtilityError> {
    let name = text
        .trim()
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .split('/')
        .next()
        .unwrap_or("")
        .trim_end_matches('.')
        .to_lowercase();
    let valid = !name.is_empty()
        && name.len() <= 253
        && name.split('.').all(|label| {
            !label.is_empty()
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.len() <= 63
                && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        });
    if valid {
        Ok(name)
    } else {
        Err(UtilityError::InvalidInput(
            tr("Saisissez un nom de site valide, par exemple wikipedia.org (lettres, chiffres, tirets et points).", "Enter a valid site name, for example wikipedia.org (letters, digits, hyphens and dots).").into(),
        ))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reply {
    Answer { ips: Vec<Ipv4Addr>, elapsed: Duration },
    NotFound { elapsed: Duration },
    Timeout,
    Failed(String),
}

/// Pose la question « adresse IPv4 de `name` ? » à `server`.
pub fn query(server: SocketAddr, name: &str, timeout: Duration) -> Reply {
    let id = (std::process::id() as u16) ^ (Instant::now().elapsed().subsec_nanos() as u16) ^ 0x5a5a;
    let packet = build_query(id, name);
    let socket = match UdpSocket::bind("0.0.0.0:0") {
        Ok(socket) => socket,
        Err(error) => return Reply::Failed(error.to_string()),
    };
    let _ = socket.set_read_timeout(Some(timeout));
    let start = Instant::now();
    if let Err(error) = socket.send_to(&packet, server) {
        return Reply::Failed(error.to_string());
    }
    let mut buffer = [0u8; 1500];
    loop {
        match socket.recv_from(&mut buffer) {
            Ok((length, from)) => {
                if from.ip() != server.ip() {
                    continue;
                }
                let elapsed = start.elapsed();
                return match parse_response(&buffer[..length], id) {
                    Ok((0, ips)) => Reply::Answer { ips, elapsed },
                    Ok((3, _)) => Reply::NotFound { elapsed },
                    Ok((code, _)) => Reply::Failed(tf!("le serveur refuse la requête (code {code})", "the server refuses the request (code {code})")),
                    Err(()) => continue, // paquet étranger : on attend la vraie réponse
                };
            }
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                return Reply::Timeout
            }
            Err(error) => return Reply::Failed(error.to_string()),
        }
    }
}

/// Construit le paquet d'une requête DNS de type A pour un nom.
pub fn build_query(id: u16, name: &str) -> Vec<u8> {
    let mut packet = Vec::with_capacity(32 + name.len());
    packet.extend_from_slice(&id.to_be_bytes());
    packet.extend_from_slice(&[0x01, 0x00]); // requête standard, récursion demandée
    packet.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]); // 1 question
    for label in name.split('.') {
        packet.push(label.len() as u8);
        packet.extend_from_slice(label.as_bytes());
    }
    packet.push(0);
    packet.extend_from_slice(&[0, 1, 0, 1]); // type A, classe IN
    packet
}

/// Renvoie (code de réponse, adresses IPv4) ; `Err` si le paquet n'est pas la réponse attendue.
pub fn parse_response(data: &[u8], id: u16) -> Result<(u8, Vec<Ipv4Addr>), ()> {
    if data.len() < 12 || data[0..2] != id.to_be_bytes() || data[2] & 0x80 == 0 {
        return Err(());
    }
    let rcode = data[3] & 0x0f;
    let questions = u16::from_be_bytes([data[4], data[5]]) as usize;
    let answers = u16::from_be_bytes([data[6], data[7]]) as usize;
    let mut at = 12;
    for _ in 0..questions {
        at = skip_name(data, at)? + 4;
    }
    let mut ips = Vec::new();
    for _ in 0..answers {
        at = skip_name(data, at)?;
        let header = data.get(at..at + 10).ok_or(())?;
        let kind = u16::from_be_bytes([header[0], header[1]]);
        let length = u16::from_be_bytes([header[8], header[9]]) as usize;
        at += 10;
        let rdata = data.get(at..at + length).ok_or(())?;
        if kind == 1 && length == 4 {
            ips.push(Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3]));
        }
        at += length;
    }
    Ok((rcode, ips))
}

/// Position juste après un nom (suite d'étiquettes, ou pointeur de compression sur 2 octets).
fn skip_name(data: &[u8], mut at: usize) -> Result<usize, ()> {
    loop {
        let length = *data.get(at).ok_or(())? as usize;
        if length == 0 {
            return Ok(at + 1);
        }
        if length & 0xc0 == 0xc0 {
            return if at + 2 <= data.len() { Ok(at + 2) } else { Err(()) };
        }
        at += 1 + length;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Faux serveur DNS : répond à une requête avec les adresses (ou le code d'erreur) demandés.
    fn fake_server(answer: Option<Vec<Ipv4Addr>>, rcode: u8) -> SocketAddr {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let address = socket.local_addr().unwrap();
        thread::spawn(move || {
            let mut buffer = [0u8; 512];
            if let Ok((length, from)) = socket.recv_from(&mut buffer) {
                let Some(ips) = answer else { return }; // ne répond pas
                let mut reply = buffer[..length].to_vec();
                reply[2] = 0x81;
                reply[3] = 0x80 | rcode;
                reply[6..8].copy_from_slice(&(ips.len() as u16).to_be_bytes());
                for ip in ips {
                    reply.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
                    reply.extend_from_slice(&ip.octets());
                }
                let _ = socket.send_to(&reply, from);
            }
        });
        address
    }

    #[test]
    fn the_query_has_the_expected_wire_format() {
        let packet = build_query(0x1234, "ab.fr");
        assert_eq!(&packet[..4], &[0x12, 0x34, 0x01, 0x00]);
        assert_eq!(&packet[12..], &[2, b'a', b'b', 2, b'f', b'r', 0, 0, 1, 0, 1]);
    }

    #[test]
    fn answers_are_read_even_with_compressed_names() {
        let server = fake_server(Some(vec![Ipv4Addr::new(93, 184, 216, 34), Ipv4Addr::new(1, 2, 3, 4)]), 0);
        match query(server, "example.com", Duration::from_secs(2)) {
            Reply::Answer { ips, .. } => assert_eq!(ips, [Ipv4Addr::new(93, 184, 216, 34), Ipv4Addr::new(1, 2, 3, 4)]),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn nxdomain_silence_and_errors_are_told_apart() {
        assert!(matches!(query(fake_server(Some(vec![]), 3), "x.test", Duration::from_secs(2)), Reply::NotFound { .. }));
        assert!(matches!(query(fake_server(Some(vec![]), 5), "x.test", Duration::from_secs(2)), Reply::Failed(_)));
        assert_eq!(query(fake_server(None, 0), "x.test", Duration::from_millis(300)), Reply::Timeout);
    }

    #[test]
    fn garbage_and_wrong_ids_are_rejected() {
        assert!(parse_response(&[1, 2, 3], 1).is_err());
        let mut reply = build_query(7, "a.fr");
        reply[2] = 0x81;
        assert!(parse_response(&reply, 8).is_err());
        assert_eq!(parse_response(&reply, 7), Ok((0, vec![])));
        let mut truncated = reply.clone();
        truncated[7] = 1; // annonce une réponse qui n'existe pas
        assert!(parse_response(&truncated, 7).is_err());
    }

    #[test]
    fn a_custom_server_is_listed_and_names_are_validated() {
        let server = fake_server(Some(vec![Ipv4Addr::UNSPECIFIED]), 0);
        let input = Input::new()
            .with("name", "https://Pub.Example.com/page")
            .with("custom", server.to_string().as_str())
            .with("system", false);
        let output = DnsTest.run(&input).unwrap();
        let grid = output.grid.unwrap();
        assert_eq!(grid.rows[0][0], "Votre serveur");
        assert_eq!(grid.rows[0][2], "Bloqué (0.0.0.0)");
        assert_eq!(output.table[0].value, "pub.example.com");
        assert!(output.text.contains("Pi-hole"));
        // En anglais, le blocage est reconnu et expliqué de la même façon.
        let input = input.with("custom", fake_server(Some(vec![Ipv4Addr::UNSPECIFIED]), 0).to_string().as_str());
        let english = multitool_core::with_lang(multitool_core::Lang::En, || DnsTest.run(&input).unwrap());
        assert_eq!(english.grid.unwrap().rows[0][2], "Blocked (0.0.0.0)");
        assert!(english.text.contains("Pi-hole"), "{}", english.text);

        for bad in ["", "a b", "-", "a..b", "é.fr"] {
            assert!(DnsTest.run(&Input::new().with("name", bad)).is_err(), "{bad}");
        }
        assert!(DnsTest.run(&Input::new().with("name", "a.fr").with("custom", "pas une adresse")).is_err());
        assert_eq!(parse_server("10.0.0.2:5353"), Some("10.0.0.2:5353".parse().unwrap()));
    }

    #[test]
    fn the_dnssec_query_carries_an_opt_record_with_the_do_bit() {
        let packet = build_query_dnssec(7, "a.fr");
        assert_eq!(&packet[10..12], [0, 1]);
        let opt = &packet[packet.len() - 11..];
        assert_eq!(opt, [0, 0, 41, 0x10, 0, 0, 0, 0x80, 0, 0, 0]);
    }

    #[test]
    fn a_server_refusing_a_bad_signature_is_protecting() {
        let id = 9;
        let mut reply = build_query(id, "dnssec-failed.org");
        reply[2] = 0x81;
        reply[3] = 0x82; // SERVFAIL
        assert_eq!(enforcement_verdict(&reply, id), Some(true));
        reply[3] = 0x80;
        assert_eq!(enforcement_verdict(&reply, id), None); // aucune adresse : rien à conclure
        reply[6..8].copy_from_slice(&1u16.to_be_bytes());
        reply.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 203, 0, 113, 9]);
        assert_eq!(enforcement_verdict(&reply, id), Some(false));
        assert_eq!(enforcement_verdict(&reply, id + 1), None);
    }

    #[test]
    fn doh_endpoints_are_known_only_for_big_public_servers() {
        assert!(doh_endpoint("1.1.1.1".parse().unwrap()).unwrap().starts_with("https://cloudflare"));
        assert_eq!(doh_endpoint("192.168.1.1".parse().unwrap()), None);
    }

    #[test]
    fn doh_is_checked_against_a_local_http_server() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let mut paths = Vec::new();
            for mode in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut buffer = [0u8; 2048];
                let n = stream.read(&mut buffer).unwrap();
                paths.push(String::from_utf8_lossy(&buffer[..n]).lines().next().unwrap_or("").to_string());
                if mode == 0 {
                    let mut body = build_query(0, "wikipedia.org");
                    body[2] = 0x81;
                    body[3] = 0x80;
                    let head = format!("HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
                    stream.write_all(head.as_bytes()).unwrap();
                    stream.write_all(&body).unwrap();
                } else {
                    stream.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap();
                }
            }
            paths
        });
        let url = format!("http://127.0.0.1:{port}/dns-query");
        assert!(doh_probe(&url, "wikipedia.org"));
        assert!(!doh_probe(&url, "wikipedia.org"));
        let paths = server.join().unwrap();
        assert!(paths[0].starts_with("GET /dns-query?dns=AAABAAABAAAAAAAA"), "{}", paths[0]);
    }

    #[test]
    fn the_authenticated_flag_is_read() {
        let mut data = [0u8; 12];
        assert!(!authenticated_data(&data));
        data[3] = 0x20;
        assert!(authenticated_data(&data));
        assert!(!authenticated_data(&[1, 2]));
    }

    #[test]
    fn a_server_answering_for_unknown_names_is_flagged_as_hijacking() {
        let server = fake_server(Some(vec![Ipv4Addr::new(203, 0, 113, 9)]), 0);
        let extras = extras_for(server);
        assert_eq!(extras.hijack, "Détourné vers 203.0.113.9");
        let honest = fake_server(Some(vec![]), 3);
        assert_eq!(extras_for(honest).hijack, "Correct (introuvable)");
    }
}
