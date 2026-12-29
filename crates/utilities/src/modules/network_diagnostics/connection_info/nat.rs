//! Type de NAT vu par des serveurs STUN (RFC 5389) : on envoie, **depuis le même port UDP**, une requête « Binding »
//! à deux serveurs ; chacun répond avec l'adresse et le port sous lesquels il a vu arriver la requête.
//! Mêmes adresse et port pour les deux : NAT « à cône » (le pair-à-pair passe en général). Port différent selon le
//! serveur : NAT « symétrique » (le pair-à-pair direct échoue souvent). Adresse identique à celle de la machine :
//! pas de NAT. Les nuances entre cône complet, restreint et à port restreint demandent un serveur STUN spécial
//! (attribut CHANGE-REQUEST), que les serveurs publics n'offrent plus : elles ne sont pas testées.

use std::net::{IpAddr, Ipv4Addr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::time::{Duration, Instant};

use multitool_core::i18n::tr;
use multitool_core::tf;

const MAGIC: u32 = 0x2112_A442;
/// Serveurs publics interrogés par défaut ; la variable `MULTITOOL_STUN` (liste séparée par des virgules) les remplace (essais).
const DEFAULT_SERVERS: [&str; 2] = ["stun.l.google.com:19302", "stun.cloudflare.com:3478"];
const REPLY_TIMEOUT: Duration = Duration::from_millis(1500);
const TRIES: usize = 2;

/// Serveurs à interroger.
pub fn servers() -> Vec<String> {
    match std::env::var("MULTITOOL_STUN") {
        Ok(list) if !list.trim().is_empty() => list.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect(),
        _ => DEFAULT_SERVERS.iter().map(|s| s.to_string()).collect(),
    }
}

/// Requête « Binding » : 20 octets d'en-tête, aucun attribut.
pub fn binding_request(transaction: &[u8; 12]) -> [u8; 20] {
    let mut packet = [0u8; 20];
    packet[0..2].copy_from_slice(&0x0001u16.to_be_bytes());
    // Longueur (2 octets) à zéro : pas d'attribut.
    packet[4..8].copy_from_slice(&MAGIC.to_be_bytes());
    packet[8..20].copy_from_slice(transaction);
    packet
}

/// Adresse vue par le serveur, lue dans sa réponse (`XOR-MAPPED-ADDRESS`, ou `MAPPED-ADDRESS` des vieux serveurs).
/// `None` si ce n'est pas une réponse « Binding » de notre requête.
pub fn parse_response(data: &[u8], transaction: &[u8; 12]) -> Option<SocketAddr> {
    if data.len() < 20 || data[0..2] != 0x0101u16.to_be_bytes() || data[4..8] != MAGIC.to_be_bytes() || data[8..20] != transaction[..] {
        return None;
    }
    let length = u16::from_be_bytes([data[2], data[3]]) as usize;
    let body = data.get(20..20 + length)?;
    let mut plain = None;
    let mut at = 0;
    while at + 4 <= body.len() {
        let kind = u16::from_be_bytes([body[at], body[at + 1]]);
        let size = u16::from_be_bytes([body[at + 2], body[at + 3]]) as usize;
        let value = body.get(at + 4..at + 4 + size)?;
        match kind {
            0x0020 => return decode_address(value, true, transaction),
            0x0001 => plain = decode_address(value, false, transaction),
            _ => {}
        }
        at += 4 + size.div_ceil(4) * 4; // les attributs sont alignés sur 4 octets
    }
    plain
}

fn decode_address(value: &[u8], xor: bool, transaction: &[u8; 12]) -> Option<SocketAddr> {
    if value.len() < 8 {
        return None;
    }
    let mut port = u16::from_be_bytes([value[2], value[3]]);
    if xor {
        port ^= (MAGIC >> 16) as u16;
    }
    match value[1] {
        1 => {
            let mut octets = [value[4], value[5], value[6], value[7]];
            if xor {
                for (o, m) in octets.iter_mut().zip(MAGIC.to_be_bytes()) {
                    *o ^= m;
                }
            }
            Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(octets)), port))
        }
        2 if value.len() >= 20 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&value[4..20]);
            if xor {
                let mut mask = [0u8; 16];
                mask[..4].copy_from_slice(&MAGIC.to_be_bytes());
                mask[4..].copy_from_slice(transaction);
                for (o, m) in octets.iter_mut().zip(mask) {
                    *o ^= m;
                }
            }
            Some(SocketAddr::new(IpAddr::V6(octets.into()), port))
        }
        _ => None,
    }
}

/// Ce qu'un serveur a vu.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Observation {
    pub server: String,
    pub mapped: SocketAddr,
}

/// Résultat des interrogations.
#[derive(Debug, Clone, Default)]
pub struct Report {
    /// Adresse locale utilisée (adresse choisie par le système pour joindre le premier serveur, et port du socket).
    pub local: Option<SocketAddr>,
    pub observations: Vec<Observation>,
    /// Serveurs qui n'ont pas répondu ou introuvables.
    pub failed: Vec<String>,
}

/// Interroge chaque serveur depuis un seul et même socket UDP IPv4.
pub fn probe(servers: &[String]) -> Report {
    let mut report = Report::default();
    let Ok(socket) = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)) else {
        report.failed = servers.to_vec();
        return report;
    };
    let port = socket.local_addr().map(|a| a.port()).unwrap_or(0);
    for server in servers {
        let Some(target) = server.to_socket_addrs().ok().and_then(|mut a| a.find(SocketAddr::is_ipv4)) else {
            report.failed.push(server.clone());
            continue;
        };
        if report.local.is_none() {
            // Adresse que le système utiliserait pour joindre ce serveur (un socket UDP « connecté » n'envoie rien).
            report.local = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok().and_then(|s| s.connect(target).ok().map(|_| s)).and_then(|s| s.local_addr().ok()).map(|a| SocketAddr::new(a.ip(), port));
        }
        match ask(&socket, target) {
            Some(mapped) => report.observations.push(Observation { server: server.clone(), mapped }),
            None => report.failed.push(server.clone()),
        }
    }
    report
}

/// Une requête, répétée une fois en cas de silence ; réponses d'une autre origine ou d'une autre transaction ignorées.
fn ask(socket: &UdpSocket, target: SocketAddr) -> Option<SocketAddr> {
    let mut transaction = [0u8; 12];
    getrandom::fill(&mut transaction).ok()?;
    let request = binding_request(&transaction);
    let mut buffer = [0u8; 576];
    for _ in 0..TRIES {
        socket.send_to(&request, target).ok()?;
        let until = Instant::now() + REPLY_TIMEOUT;
        loop {
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            socket.set_read_timeout(Some(left)).ok()?;
            match socket.recv_from(&mut buffer) {
                Ok((n, from)) if from == target => {
                    if let Some(mapped) = parse_response(&buffer[..n], &transaction) {
                        return Some(mapped);
                    }
                }
                Ok(_) => {}
                Err(_) => break,
            }
        }
    }
    None
}

/// Verdict sur le NAT.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Aucun serveur n'a répondu.
    Blocked,
    /// L'adresse vue de l'extérieur est celle de la machine.
    None,
    /// Un seul serveur a répondu : on ne peut pas comparer.
    Unknown,
    /// Même adresse et même port pour tous les serveurs.
    Cone,
    /// Le port ou l'adresse change selon le serveur.
    Symmetric,
}

pub fn classify(report: &Report) -> Kind {
    let Some(first) = report.observations.first() else { return Kind::Blocked };
    if report.local.is_some_and(|local| report.observations.iter().all(|o| o.mapped == local)) {
        return Kind::None;
    }
    if report.observations.len() < 2 {
        return Kind::Unknown;
    }
    if report.observations.iter().all(|o| o.mapped == first.mapped) { Kind::Cone } else { Kind::Symmetric }
}

/// Adresse du bloc 100.64.0.0/10, réservé au partage d'adresses par les opérateurs (CG-NAT).
pub fn is_carrier_grade(ip: IpAddr) -> bool {
    matches!(ip, IpAddr::V4(v4) if v4.octets()[0] == 100 && (v4.octets()[1] & 0xc0) == 0x40)
}

/// Lignes du tableau et conseil. `public_ip` : adresse publique donnée par le service web, si elle est connue.
pub fn describe(report: &Report, public_ip: Option<&str>) -> (Vec<(String, String)>, String) {
    let kind = classify(report);
    let mut rows: Vec<(String, String)> = Vec::new();
    let verdict = match kind {
        Kind::Blocked => tr("indéterminé : aucun serveur STUN n'a répondu (UDP sortant bloqué par un pare-feu, ou pas d'accès à internet)", "undetermined: no STUN server answered (outgoing UDP blocked by a firewall, or no internet access)").to_string(),
        Kind::None => tr("aucun : la machine est joignable directement, avec son adresse publique", "none: the machine is directly reachable, with its public address").to_string(),
        Kind::Unknown => tr("indéterminé : un seul serveur a répondu, il en faut deux pour comparer", "undetermined: only one server answered, two are needed to compare").to_string(),
        Kind::Cone => tr("à cône (adresse et port identiques pour tous les serveurs) : le pair-à-pair, les jeux et la visioconférence passent en général sans relais", "cone (same address and port for all servers): peer-to-peer, games and video calls usually work without a relay").to_string(),
        Kind::Symmetric => tr("symétrique (le port ou l'adresse change selon le serveur contacté) : le pair-à-pair direct échoue souvent, jeux et visioconférences passent par un serveur relais", "symmetric (the port or address changes depending on the server contacted): direct peer-to-peer often fails, games and video calls go through a relay server").to_string(),
    };
    rows.push((tr("Type de NAT", "NAT type").into(), verdict));
    if let Some(first) = report.observations.first() {
        let seen: Vec<String> = report.observations.iter().map(|o| tf!("{} (vu par {})", "{} (seen by {})", o.mapped, o.server)).collect();
        rows.push((tr("Adresse vue de l'extérieur (STUN)", "Address seen from outside (STUN)").into(), if kind == Kind::Cone || report.observations.len() == 1 { first.mapped.to_string() } else { seen.join(tr(" ; ", "; ")) }));
        if let Some(local) = report.local.filter(|l| l.ip() != first.mapped.ip() || l.port() != first.mapped.port()) {
            let kept = report.observations.iter().all(|o| o.mapped.port() == local.port());
            rows.push((tr("Port conservé par le routeur", "Port preserved by the router").into(), if kept { tf!("oui (port {})", "yes (port {})", local.port()) } else { tf!("non (port local {}, vu de l'extérieur : {})", "no (local port {}, seen from outside: {})", local.port(), report.observations.iter().map(|o| o.mapped.port().to_string()).collect::<Vec<_>>().join(", ")) }));
        }
        if is_carrier_grade(first.mapped.ip()) {
            rows.push((tr("Partage d'adresse (CG-NAT)", "Address sharing (CG-NAT)").into(), tr("probable : l'adresse vue de l'extérieur est dans le bloc 100.64.0.0/10 réservé aux opérateurs ; l'accès depuis internet vers cette connexion (hébergement, redirection de port) n'est pas possible", "probable: the address seen from outside is in the 100.64.0.0/10 block reserved for providers; access from the internet to this connection (hosting, port forwarding) is not possible").into()));
        }
        if let Some(web) = public_ip.and_then(|p| p.parse::<IpAddr>().ok()).filter(|w| w.is_ipv4() && *w != first.mapped.ip()) {
            rows.push((tr("Adresse publique différente", "Different public address").into(), tf!("le service web voit {web}, les serveurs STUN {} : un VPN, un proxy ou plusieurs sorties vers internet sont probables", "the web service sees {web}, the STUN servers {}: a VPN, a proxy or several exits to the internet are likely", first.mapped.ip())));
        }
    }
    if !report.failed.is_empty() && kind != Kind::Blocked {
        rows.push((tr("Serveurs STUN sans réponse", "STUN servers with no answer").into(), report.failed.join(", ")));
    }
    let note = tr("Type de NAT : mesure faite avec des requêtes STUN envoyées depuis un même port UDP à deux serveurs publics. Elle distingue « à cône » et « symétrique » ; les nuances cône complet, restreint ou à port restreint demandent un serveur STUN spécial et ne sont pas testées.", "NAT type: measured with STUN requests sent from the same UDP port to two public servers. It tells “cone” from “symmetric”; the variants full cone, restricted and port-restricted need a special STUN server and are not tested.").to_string();
    (rows, note)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::thread;

    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    /// Réponse « Binding » de serveur, avec l'adresse `seen` en XOR-MAPPED-ADDRESS (ou MAPPED-ADDRESS si `xor` est faux).
    fn response(transaction: &[u8; 12], seen: SocketAddr, xor: bool) -> Vec<u8> {
        let mut value = vec![0u8, if seen.is_ipv4() { 1 } else { 2 }];
        let mut port = seen.port();
        if xor {
            port ^= (MAGIC >> 16) as u16;
        }
        value.extend(port.to_be_bytes());
        match seen.ip() {
            IpAddr::V4(v4) => {
                let mut o = v4.octets();
                if xor {
                    for (b, m) in o.iter_mut().zip(MAGIC.to_be_bytes()) {
                        *b ^= m;
                    }
                }
                value.extend(o);
            }
            IpAddr::V6(v6) => {
                let mut o = v6.octets();
                if xor {
                    let mut mask = [0u8; 16];
                    mask[..4].copy_from_slice(&MAGIC.to_be_bytes());
                    mask[4..].copy_from_slice(transaction);
                    for (b, m) in o.iter_mut().zip(mask) {
                        *b ^= m;
                    }
                }
                value.extend(o);
            }
        }
        let mut attribute = Vec::new();
        attribute.extend(if xor { 0x0020u16 } else { 0x0001u16 }.to_be_bytes());
        attribute.extend((value.len() as u16).to_be_bytes());
        attribute.extend(&value);
        let mut packet = Vec::new();
        packet.extend(0x0101u16.to_be_bytes());
        packet.extend((attribute.len() as u16).to_be_bytes());
        packet.extend(MAGIC.to_be_bytes());
        packet.extend(transaction);
        packet.extend(attribute);
        packet
    }

    /// Faux serveur STUN local : répond à chaque requête avec l'adresse fabriquée par `seen(source réelle)`.
    fn fake_server(seen: impl Fn(SocketAddr) -> SocketAddr + Send + 'static) -> (String, Arc<AtomicBool>) {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.set_read_timeout(Some(Duration::from_millis(50))).unwrap();
        let name = socket.local_addr().unwrap().to_string();
        let stop = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stop);
        thread::spawn(move || {
            let mut buffer = [0u8; 128];
            while !flag.load(Ordering::Relaxed) {
                if let Ok((n, from)) = socket.recv_from(&mut buffer) {
                    if n == 20 && buffer[0..2] == [0, 1] && buffer[4..8] == MAGIC.to_be_bytes() {
                        let mut transaction = [0u8; 12];
                        transaction.copy_from_slice(&buffer[8..20]);
                        let _ = socket.send_to(&response(&transaction, seen(from), true), from);
                    }
                }
            }
        });
        (name, stop)
    }

    #[test]
    fn the_request_is_a_valid_binding_request() {
        let tx = [7u8; 12];
        let p = binding_request(&tx);
        assert_eq!(&p[0..4], &[0, 1, 0, 0]);
        assert_eq!(&p[4..8], &[0x21, 0x12, 0xa4, 0x42]);
        assert_eq!(&p[8..], &tx);
    }

    #[test]
    fn responses_are_decoded_in_both_address_families_and_without_xor() {
        let tx = [3u8; 12];
        for seen in ["203.0.113.9:54321", "[2001:db8::7]:4000"] {
            assert_eq!(parse_response(&response(&tx, addr(seen), true), &tx), Some(addr(seen)));
            assert_eq!(parse_response(&response(&tx, addr(seen), false), &tx), Some(addr(seen)), "ancien MAPPED-ADDRESS");
        }
    }

    #[test]
    fn foreign_or_damaged_responses_are_refused() {
        let tx = [3u8; 12];
        let good = response(&tx, addr("198.51.100.1:1000"), true);
        assert!(parse_response(&good, &[4u8; 12]).is_none(), "autre transaction");
        let mut wrong_cookie = good.clone();
        wrong_cookie[4] ^= 1;
        assert!(parse_response(&wrong_cookie, &tx).is_none());
        let mut not_a_response = good.clone();
        not_a_response[1] = 0x11;
        assert!(parse_response(&not_a_response, &tx).is_none());
        assert!(parse_response(&good[..22], &tx).is_none(), "tronquée");
        assert!(parse_response(&[], &tx).is_none());
        let mut attributes_first = vec![0x80, 0x22, 0, 4, b'a', b'b', b'c', b'd'];
        attributes_first.extend(&good[20..]); // un attribut inconnu (SOFTWARE) avant l'adresse
        let mut packet = good[..20].to_vec();
        packet[2..4].copy_from_slice(&(attributes_first.len() as u16).to_be_bytes());
        packet.extend(attributes_first);
        assert_eq!(parse_response(&packet, &tx), Some(addr("198.51.100.1:1000")), "attributs inconnus sautés");
    }

    #[test]
    fn classification_follows_the_observations() {
        let obs = |server: &str, mapped: &str| Observation { server: server.into(), mapped: addr(mapped) };
        let local = Some(addr("192.168.1.10:5000"));
        assert_eq!(classify(&Report::default()), Kind::Blocked);
        assert_eq!(classify(&Report { local, observations: vec![obs("a", "203.0.113.5:5000"), obs("b", "203.0.113.5:5000")], failed: vec![] }), Kind::Cone);
        assert_eq!(classify(&Report { local, observations: vec![obs("a", "203.0.113.5:40001"), obs("b", "203.0.113.5:40002")], failed: vec![] }), Kind::Symmetric);
        assert_eq!(classify(&Report { local, observations: vec![obs("a", "203.0.113.5:1")], failed: vec!["b".into()] }), Kind::Unknown);
        assert_eq!(classify(&Report { local: Some(addr("203.0.113.5:5000")), observations: vec![obs("a", "203.0.113.5:5000"), obs("b", "203.0.113.5:5000")], failed: vec![] }), Kind::None);
        assert_eq!(classify(&Report { local: Some(addr("203.0.113.5:5000")), observations: vec![obs("a", "203.0.113.5:6000")], failed: vec![] }), Kind::Unknown, "même adresse mais port changé : il y a bien un NAT");
    }

    #[test]
    fn carrier_grade_space_is_recognised() {
        assert!(is_carrier_grade("100.64.0.1".parse().unwrap()) && is_carrier_grade("100.127.255.254".parse().unwrap()));
        assert!(!is_carrier_grade("100.128.0.1".parse().unwrap()) && !is_carrier_grade("100.63.255.255".parse().unwrap()) && !is_carrier_grade("192.168.0.1".parse().unwrap()));
    }

    #[test]
    fn descriptions_name_the_type_and_explain_the_consequences() {
        let obs = |server: &str, mapped: &str| Observation { server: server.into(), mapped: addr(mapped) };
        let local = Some(addr("192.168.1.10:5000"));
        let cone = Report { local, observations: vec![obs("a", "100.64.3.3:5000"), obs("b", "100.64.3.3:5000")], failed: vec![] };
        let (rows, note) = describe(&cone, Some("198.51.100.7"));
        let get = |label: &str| rows.iter().find(|(k, _)| k == label).map(|(_, v)| v.clone());
        assert!(get("Type de NAT").unwrap().starts_with("à cône"));
        assert_eq!(get("Adresse vue de l'extérieur (STUN)").as_deref(), Some("100.64.3.3:5000"));
        assert!(get("Partage d'adresse (CG-NAT)").unwrap().contains("100.64.0.0/10"));
        assert!(get("Adresse publique différente").unwrap().contains("198.51.100.7"));
        assert!(note.contains("cône complet"));
        let symmetric = Report { local, observations: vec![obs("a", "203.0.113.5:40001"), obs("b", "203.0.113.5:40077")], failed: vec!["c".into()] };
        let (rows, _) = describe(&symmetric, Some("203.0.113.5"));
        let get = |label: &str| rows.iter().find(|(k, _)| k == label).map(|(_, v)| v.clone());
        assert!(get("Type de NAT").unwrap().starts_with("symétrique"));
        assert!(get("Adresse vue de l'extérieur (STUN)").unwrap().contains("(vu par a)") && get("Adresse vue de l'extérieur (STUN)").unwrap().contains("(vu par b)"));
        assert_eq!(get("Port conservé par le routeur").unwrap(), "non (port local 5000, vu de l'extérieur : 40001, 40077)");
        assert_eq!(get("Serveurs STUN sans réponse").as_deref(), Some("c"));
        assert!(get("Adresse publique différente").is_none(), "même adresse que le service web");
        let (rows, _) = describe(&Report::default(), None);
        assert!(rows[0].1.starts_with("indéterminé : aucun serveur STUN"));
        assert_eq!(rows.len(), 1);
    }

    #[test]
    fn probing_fake_servers_tells_cone_from_symmetric() {
        // Deux serveurs qui renvoient l'adresse et le port réels de la requête : sur la boucle locale, aucune traduction (« aucun NAT »).
        let (a, stop_a) = fake_server(|from| from);
        let (b, stop_b) = fake_server(|from| from);
        let direct = probe(&[a.clone(), b.clone()]);
        assert_eq!(direct.observations.len(), 2, "{direct:?}");
        assert_eq!(direct.local.unwrap().ip().to_string(), "127.0.0.1");
        assert_eq!(classify(&direct), Kind::None);
        // Un routeur à cône : même adresse externe fabriquée pour les deux serveurs, port conservé.
        let (c, stop_c) = fake_server(|from| SocketAddr::new("203.0.113.5".parse().unwrap(), from.port()));
        let (d, stop_d) = fake_server(|from| SocketAddr::new("203.0.113.5".parse().unwrap(), from.port()));
        assert_eq!(classify(&probe(&[c.clone(), d])), Kind::Cone);
        // Un routeur symétrique : le port externe dépend du serveur.
        let (e, stop_e) = fake_server(|from| SocketAddr::new("203.0.113.5".parse().unwrap(), from.port().wrapping_add(1000)));
        let report = probe(&[c, e]);
        assert_eq!(classify(&report), Kind::Symmetric, "{report:?}");
        for stop in [stop_a, stop_b, stop_c, stop_d, stop_e] {
            stop.store(true, Ordering::Relaxed);
        }
    }

    #[test]
    fn a_silent_or_unknown_server_is_reported_as_failed() {
        let silent = UdpSocket::bind("127.0.0.1:0").unwrap();
        let name = silent.local_addr().unwrap().to_string();
        let started = Instant::now();
        let report = probe(&[name.clone(), "nom-qui-n-existe-pas.invalid:3478".into()]);
        assert!(report.observations.is_empty());
        assert_eq!(report.failed.len(), 2);
        assert!(started.elapsed() < Duration::from_secs(8), "{:?}", started.elapsed());
        assert_eq!(classify(&report), Kind::Blocked);
    }

    #[test]
    fn servers_come_from_the_environment_and_the_tool_reports_the_nat() {
        // Seul test à toucher à la variable d'environnement : pas de course avec les autres.
        std::env::remove_var("MULTITOOL_STUN");
        assert_eq!(servers(), DEFAULT_SERVERS.map(String::from));
        std::env::set_var("MULTITOOL_STUN", " 127.0.0.1:1 , ,127.0.0.1:2");
        assert_eq!(servers(), vec!["127.0.0.1:1", "127.0.0.1:2"]);

        // Dans l'outil : deux faux serveurs qui voient un routeur symétrique.
        let (a, stop_a) = fake_server(|from| SocketAddr::new("203.0.113.5".parse().unwrap(), from.port().wrapping_add(1)));
        let (b, stop_b) = fake_server(|from| SocketAddr::new("203.0.113.5".parse().unwrap(), from.port().wrapping_add(2)));
        std::env::set_var("MULTITOOL_STUN", format!("{a},{b}"));
        let input = multitool_core::Input::new().with("public_ip", false).with("nat", true);
        let output = multitool_core::Utility::run(&super::super::ConnectionInfo, &input).unwrap();
        std::env::remove_var("MULTITOOL_STUN");
        for stop in [stop_a, stop_b] {
            stop.store(true, Ordering::Relaxed);
        }
        let verdict = output.table.iter().find(|e| e.label == "Type de NAT").expect("ligne « Type de NAT »");
        assert!(verdict.value.starts_with("symétrique"), "{}", verdict.value);
        assert!(output.text.contains("cône complet"), "{}", output.text);
        let without = multitool_core::Utility::run(&super::super::ConnectionInfo, &multitool_core::Input::new().with("public_ip", false)).unwrap();
        assert!(without.table.iter().all(|e| e.label != "Type de NAT"), "case décochée : aucun essai STUN");
    }
}
