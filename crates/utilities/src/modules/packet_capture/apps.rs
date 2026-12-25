//! Protocoles applicatifs : DNS (et mDNS, LLMNR), DHCP, HTTP, TLS, SSH, et détection du texte lisible.
//! Chaque décodeur remplit la ligne de résumé et l'explication en clair quand il reconnaît le contenu.

use std::net::{Ipv4Addr, Ipv6Addr};

use super::dissect::{be16, be32};
use super::model::{mac_text, Dissected, Layer};

use multitool_core::i18n::tr;
use multitool_core::tf;

/// Reconnaît l'application d'un datagramme UDP d'après les ports et le contenu (DNS, mDNS, LLMNR, DHCP, SSDP, NTP, QUIC) ; sinon affiche le texte lisible.
pub fn udp_payload(d: &mut Dissected, sport: u16, dport: u16, p: &[u8]) {
    let either = |port: u16| sport == port || dport == port;
    if p.is_empty() {
        return;
    }
    if either(53) || either(5353) || either(5355) {
        let name = if either(5353) { "mDNS" } else if either(5355) { "LLMNR" } else { "DNS" };
        if dns(d, p, name) {
            return;
        }
    }
    if (either(67) || either(68)) && dhcp(d, p) {
        return;
    }
    if either(1900) && (p.starts_with(b"M-SEARCH") || p.starts_with(b"NOTIFY")) {
        d.proto = "SSDP".into();
        d.facts.protos.push("ssdp");
        d.info = String::from_utf8_lossy(p).lines().next().unwrap_or("").to_string();
        d.explain = tf!("{} cherche ou annonce des appareils UPnP (imprimantes, TV, box…) sur le réseau local.", "{} looks for or announces UPnP devices (printers, TVs, routers…) on the local network.", d.src);
        readable(d, p);
        return;
    }
    if either(123) && p.len() >= 48 {
        d.proto = "NTP".into();
        d.facts.protos.push("ntp");
        let mode = p[0] & 7;
        d.info = format!("NTP {}", if mode == 3 { tr("requête d'heure", "time request") } else if mode == 4 { tr("réponse d'heure", "time reply") } else { "message" });
        d.explain = if mode == 3 { tf!("{} demande l'heure exacte à {}.", "{} asks {} for the exact time.", d.src, d.dst) } else { tf!("{} donne l'heure à {}.", "{} gives the time to {}.", d.src, d.dst) };
        return;
    }
    // QUIC (HTTP/3) : paquet long dont le bit fixe est positionné, sur le port 443.
    if either(443) && p.len() > 5 && p[0] & 0xc0 == 0xc0 {
        d.proto = "QUIC".into();
        d.facts.protos.push("quic");
        d.info = format!("QUIC (HTTP/3) {sport} → {dport} Len={}", p.len());
        d.explain = tf!("{} échange des données chiffrées en QUIC (HTTP/3) avec {} : seul leur volume est visible.", "{} exchanges encrypted data over QUIC (HTTP/3) with {}: only its volume is visible.", d.src, d.dst);
        return;
    }
    readable(d, p);
}

/// Reconnaît l'application d'un segment TCP d'après les ports et le contenu (DNS, HTTP, TLS) ; sinon affiche le texte lisible.
pub fn tcp_payload(d: &mut Dissected, sport: u16, dport: u16, p: &[u8]) {
    if (sport == 53 || dport == 53) && p.len() > 2 && dns(d, &p[2..], "DNS") {
        return;
    }
    if http(d, p) || tls(d, p) {
        return;
    }
    if p.starts_with(b"SSH-") {
        let banner = String::from_utf8_lossy(p).lines().next().unwrap_or("").trim().to_string();
        d.proto = "SSH".into();
        d.facts.protos.push("ssh");
        d.info = tf!("Bannière SSH : {banner}", "SSH banner: {banner}");
        d.explain = tf!("{} annonce son logiciel SSH ({banner}) : début d'une connexion à distance chiffrée.", "{} announces its SSH software ({banner}): start of an encrypted remote connection.", d.src);
        return;
    }
    readable(d, p);
}

/// Ajoute le contenu en texte lisible s'il y en a (au moins 85 % de caractères imprimables).
fn readable(d: &mut Dissected, p: &[u8]) {
    if p.len() < 4 {
        return;
    }
    let sample = &p[..p.len().min(4000)];
    let printable = sample.iter().filter(|b| matches!(b, 0x20..=0x7e | b'\n' | b'\r' | b'\t')).count();
    if printable * 100 >= sample.len() * 85 {
        d.text = Some(String::from_utf8_lossy(sample).replace('\r', ""));
    }
}

// ---------------------------------------------------------------- DNS

/// Nom du type d'enregistrement DNS (A, AAAA, MX…), ou son numéro s'il est rare.
fn dns_type(t: u16) -> String {
    match t {
        1 => "A".into(),
        2 => "NS".into(),
        5 => "CNAME".into(),
        6 => "SOA".into(),
        12 => "PTR".into(),
        15 => "MX".into(),
        16 => "TXT".into(),
        28 => "AAAA".into(),
        33 => "SRV".into(),
        41 => "OPT".into(),
        43 => "DS".into(),
        48 => "DNSKEY".into(),
        64 | 65 => "HTTPS".into(),
        255 => "ANY".into(),
        other => format!("type {other}"),
    }
}

/// Nom DNS avec compression ; renvoie le nom et la position qui suit dans le flux d'origine.
fn dns_name(m: &[u8], start: usize) -> Option<(String, usize)> {
    let (mut pos, mut after, mut jumps) = (start, None, 0);
    let mut name = String::new();
    loop {
        let len = *m.get(pos)? as usize;
        if len == 0 {
            pos += 1;
            break;
        }
        if len & 0xc0 == 0xc0 {
            let target = ((len & 0x3f) << 8) | usize::from(*m.get(pos + 1)?);
            after.get_or_insert(pos + 2);
            jumps += 1;
            if jumps > 10 || target >= m.len() {
                return None;
            }
            pos = target;
            continue;
        }
        let label = m.get(pos + 1..pos + 1 + len)?;
        if !name.is_empty() {
            name.push('.');
        }
        name.push_str(&String::from_utf8_lossy(label));
        pos += 1 + len;
        if name.len() > 255 {
            return None;
        }
    }
    Some((if name.is_empty() { ".".into() } else { name }, after.unwrap_or(pos)))
}

/// Texte lisible de la donnée d'une réponse DNS (adresse, nom, texte…) ; `?` si elle est tronquée.
fn dns_rdata(m: &[u8], pos: usize, len: usize, kind: u16) -> String {
    let data = match m.get(pos..pos + len) {
        Some(d) => d,
        None => return "?".into(),
    };
    match kind {
        1 if len == 4 => Ipv4Addr::new(data[0], data[1], data[2], data[3]).to_string(),
        28 if len == 16 => {
            let mut a = [0u8; 16];
            a.copy_from_slice(data);
            Ipv6Addr::from(a).to_string()
        }
        2 | 5 | 12 => dns_name(m, pos).map(|(n, _)| n).unwrap_or_else(|| "?".into()),
        15 if len > 2 => dns_name(m, pos + 2).map(|(n, _)| tf!("{} (priorité {})", "{} (priority {})", n, be16(m, pos).unwrap_or(0))).unwrap_or_else(|| "?".into()),
        16 => {
            let (mut o, mut parts) = (0, Vec::new());
            while o < data.len() {
                let l = usize::from(data[o]);
                parts.push(String::from_utf8_lossy(data.get(o + 1..o + 1 + l).unwrap_or(&[])).into_owned());
                o += 1 + l;
            }
            format!("\"{}\"", parts.join(""))
        }
        33 if len > 6 => dns_name(m, pos + 6).map(|(n, _)| format!("{}:{}", n, be16(m, pos + 4).unwrap_or(0))).unwrap_or_else(|| "?".into()),
        _ => tf!("{len} octets", "{len} bytes"),
    }
}

/// Décode un message DNS (aussi mDNS et LLMNR) : question ou réponse, avec explication ; renvoie `false` si ce n'est pas du DNS.
fn dns(d: &mut Dissected, m: &[u8], label: &str) -> bool {
    if m.len() < 12 {
        return false;
    }
    let (id, flags) = (be16(m, 0).unwrap_or(0), be16(m, 2).unwrap_or(0));
    let (qd, an) = (usize::from(be16(m, 4).unwrap_or(0)), usize::from(be16(m, 6).unwrap_or(0)));
    let (ns, ar) = (be16(m, 8).unwrap_or(0), be16(m, 10).unwrap_or(0));
    let opcode = (flags >> 11) & 0xf;
    if qd > 20 || an > 200 || opcode > 5 || (qd == 0 && an == 0) {
        return false;
    }
    let response = flags & 0x8000 != 0;
    let rcode = flags & 0xf;
    let mut pos = 12;
    let mut questions = Vec::new();
    for _ in 0..qd {
        let Some((name, next)) = dns_name(m, pos) else { return false };
        let (Some(kind), Some(_class)) = (be16(m, next), be16(m, next + 2)) else { return false };
        questions.push((name, kind));
        pos = next + 4;
    }
    let mut answers = Vec::new();
    for _ in 0..an.min(30) {
        let Some((name, next)) = dns_name(m, pos) else { break };
        let (Some(kind), Some(ttl), Some(len)) = (be16(m, next), be32(m, next + 4), be16(m, next + 8)) else { break };
        let len = usize::from(len);
        let value = dns_rdata(m, next + 10, len, kind);
        answers.push((name, kind, ttl, value));
        pos = next + 10 + len;
    }
    let mut layer = Layer::new(label);
    layer
        .add(tr("Identifiant", "Identifier"), format!("0x{id:04x}"))
        .add(tr("Type de message", "Message type"), if response { tr("réponse", "response") } else { tr("requête", "query") })
        .add(tr("Récursion demandée", "Recursion desired"), if flags & 0x0100 != 0 { tr("oui", "yes") } else { tr("non", "no") })
        .add(tr("Réponse faisant autorité", "Authoritative answer"), if flags & 0x0400 != 0 { tr("oui", "yes") } else { tr("non", "no") })
        .add(tr("Message tronqué", "Truncated message"), if flags & 0x0200 != 0 { tr("oui", "yes") } else { tr("non", "no") })
        .add(tr("Code de retour", "Return code"), rcode_text(rcode))
        .add(tr("Questions / réponses / autorité / compléments", "Questions / answers / authority / additional"), format!("{qd} / {an} / {ns} / {ar}"));
    for (name, kind) in &questions {
        layer.add(tr("Question", "Question"), format!("{name} ({})", dns_type(*kind)));
        d.facts.names.push(name.clone());
    }
    for (name, kind, ttl, value) in &answers {
        layer.add(tr("Réponse", "Answer"), tf!("{name} {} {value} (valable {ttl} s)", "{name} {} {value} (valid {ttl} s)", dns_type(*kind)));
    }
    d.layers.push(layer);
    d.proto = label.into();
    d.facts.protos.push("dns");
    if label != "DNS" {
        d.facts.protos.push(if label == "mDNS" { "mdns" } else { "llmnr" });
    }
    let q = questions.first();
    let qtext = q.map(|(n, k)| format!("{} {n}", dns_type(*k))).unwrap_or_default();
    let qname = q.map(|(n, _)| n.as_str()).unwrap_or("?");
    let qkind = q.map(|(_, k)| dns_type(*k)).unwrap_or_default();
    if !response {
        d.info = tf!("Requête {label} 0x{id:04x} {qtext}", "{label} query 0x{id:04x} {qtext}");
        d.explain = tf!(
            "{} demande à {} l'adresse (enregistrement {qkind}) du nom « {qname} ».", "{} asks {} for the address ({qkind} record) of the name “{qname}”.",
            d.src, d.dst
        );
    } else if rcode == 3 {
        d.info = tf!("Réponse {label} 0x{id:04x} : « {qname} » n'existe pas (NXDOMAIN)", "{label} reply 0x{id:04x}: “{qname}” does not exist (NXDOMAIN)");
        d.explain = tf!("{} répond que le nom « {qname} » n'existe pas. Un serveur filtrant (Pi-hole, contrôle parental) peut aussi répondre ainsi pour bloquer un site.", "{} answers that the name “{qname}” does not exist. A filtering server (Pi-hole, parental controls) can also answer like this to block a site.", d.src);
    } else if rcode != 0 {
        d.info = tf!("Réponse {label} 0x{id:04x} : erreur {}", "{label} reply 0x{id:04x}: error {}", rcode_text(rcode));
        d.explain = tf!("{} signale une erreur pour « {qname} » : {}.", "{} reports an error for “{qname}”: {}.", d.src, rcode_text(rcode));
    } else if answers.is_empty() {
        d.info = tf!("Réponse {label} 0x{id:04x} {qtext} : aucune donnée", "{label} reply 0x{id:04x} {qtext}: no data");
        d.explain = tf!("{} répond qu'il n'a aucun enregistrement {qkind} pour « {qname} ».", "{} answers that it has no {qkind} record for “{qname}”.", d.src);
    } else {
        let list: Vec<String> = answers.iter().map(|(_, k, _, v)| format!("{} {v}", dns_type(*k))).collect();
        d.info = tf!("Réponse {label} 0x{id:04x} {qname} → {}", "{label} reply 0x{id:04x} {qname} → {}", list.join(", "));
        d.explain = tf!("{} répond que « {qname} » correspond à {}.", "{} answers that “{qname}” corresponds to {}.", d.src, list.join(", "));
    }
    true
}

/// Signification française d'un code de réponse DNS.
fn rcode_text(code: u16) -> String {
    match code {
        0 => tr("aucune erreur", "no error").into(),
        1 => tr("requête mal formée", "malformed query").into(),
        2 => tr("échec du serveur", "server failure").into(),
        3 => tr("nom inexistant (NXDOMAIN)", "nonexistent name (NXDOMAIN)").into(),
        4 => tr("non implémenté", "not implemented").into(),
        5 => tr("refusé", "refused").into(),
        other => format!("code {other}"),
    }
}

// ---------------------------------------------------------------- DHCP

/// Décode un message DHCP (découverte, offre, requête, accusé) avec l'adresse proposée ; renvoie `false` si ce n'est pas du DHCP.
fn dhcp(d: &mut Dissected, p: &[u8]) -> bool {
    if p.len() < 241 || be32(p, 236) != Some(0x6382_5363) {
        return false;
    }
    let op = p[0];
    let xid = be32(p, 4).unwrap_or(0);
    let ip = |o: usize| Ipv4Addr::new(p[o], p[o + 1], p[o + 2], p[o + 3]);
    let (ciaddr, yiaddr, siaddr) = (ip(12), ip(16), ip(20));
    let client_mac = mac_text(&p[28..34]);
    let (mut kind, mut requested, mut host, mut server, mut lease) = (0u8, None, None, None, None);
    let (mut router, mut dns_servers) = (None, Vec::new());
    let mut o = 240;
    while o < p.len() {
        let code = p[o];
        if code == 255 {
            break;
        }
        if code == 0 {
            o += 1;
            continue;
        }
        let Some(&len) = p.get(o + 1) else { break };
        let len = usize::from(len);
        let Some(v) = p.get(o + 2..o + 2 + len) else { break };
        match code {
            53 if len == 1 => kind = v[0],
            50 if len == 4 => requested = Some(Ipv4Addr::new(v[0], v[1], v[2], v[3])),
            12 => host = Some(String::from_utf8_lossy(v).into_owned()),
            54 if len == 4 => server = Some(Ipv4Addr::new(v[0], v[1], v[2], v[3])),
            51 if len == 4 => lease = be32(v, 0),
            3 if len >= 4 => router = Some(Ipv4Addr::new(v[0], v[1], v[2], v[3])),
            6 => dns_servers = v.chunks_exact(4).map(|c| Ipv4Addr::new(c[0], c[1], c[2], c[3]).to_string()).collect(),
            _ => {}
        }
        o += 2 + len;
    }
    let kind_name = match kind {
        1 => "Discover",
        2 => "Offer",
        3 => "Request",
        4 => "Decline",
        5 => "ACK",
        6 => "NAK",
        7 => "Release",
        8 => "Inform",
        _ => "message",
    };
    let mut layer = Layer::new(tr("DHCP (attribution d'adresse IP)", "DHCP (IP address assignment)"));
    layer
        .add(tr("Type de message", "Message type"), kind_name)
        .add(tr("Sens", "Direction"), if op == 1 { tr("du client vers le serveur", "from client to server") } else { tr("du serveur vers le client", "from server to client") })
        .add(tr("Identifiant de transaction", "Transaction ID"), format!("0x{xid:08x}"))
        .add(tr("MAC du client", "Client MAC"), &client_mac);
    if ciaddr != Ipv4Addr::UNSPECIFIED {
        layer.add(tr("IP actuelle du client", "Client's current IP"), ciaddr.to_string());
    }
    if yiaddr != Ipv4Addr::UNSPECIFIED {
        layer.add(tr("IP proposée ou attribuée", "Offered or assigned IP"), yiaddr.to_string());
    }
    if siaddr != Ipv4Addr::UNSPECIFIED {
        layer.add(tr("IP du serveur suivant", "Next server IP"), siaddr.to_string());
    }
    if let Some(r) = requested {
        layer.add(tr("IP demandée", "Requested IP"), r.to_string());
    }
    if let Some(h) = &host {
        layer.add(tr("Nom de la machine", "Machine name"), h);
        d.facts.names.push(h.clone());
    }
    if let Some(s) = server {
        layer.add(tr("Serveur DHCP", "DHCP server"), s.to_string());
    }
    if let Some(l) = lease {
        layer.add(tr("Durée du bail", "Lease time"), format!("{} h", l / 3600));
    }
    if let Some(r) = router {
        layer.add(tr("Passerelle", "Gateway"), r.to_string());
    }
    if !dns_servers.is_empty() {
        layer.add(tr("Serveurs DNS", "DNS servers"), dns_servers.join(", "));
    }
    d.layers.push(layer);
    d.proto = "DHCP".into();
    d.facts.protos.push("dhcp");
    let who = host.clone().map(|h| format!("{h} ({client_mac})")).unwrap_or(client_mac);
    d.info = format!("DHCP {kind_name} - transaction 0x{xid:08x}");
    d.explain = match kind {
        1 => tf!("{who} vient de se connecter et cherche un serveur DHCP pour obtenir une adresse IP.", "{who} has just connected and is looking for a DHCP server to get an IP address."),
        2 => tf!("Le serveur DHCP {} propose l'adresse {yiaddr} à {who}.", "The DHCP server {} offers the address {yiaddr} to {who}.", d.src),
        3 => tf!("{who} demande officiellement l'adresse {} au serveur DHCP.", "{who} formally requests the address {} from the DHCP server.", requested.map(|r| r.to_string()).unwrap_or_else(|| tr("proposée", "offered").into())),
        5 => tf!("Le serveur DHCP confirme : {who} peut utiliser {yiaddr}{}.", "The DHCP server confirms: {who} may use {yiaddr}{}.", lease.map(|l| tf!(" pendant {} h", " for {} h", l / 3600)).unwrap_or_default()),
        6 => tf!("Le serveur DHCP refuse la demande de {who} (NAK) : il devra recommencer.", "The DHCP server refuses the request of {who} (NAK): it will have to start again."),
        7 => tf!("{who} rend son adresse IP au serveur DHCP.", "{who} gives its IP address back to the DHCP server."),
        4 => tf!("{who} refuse l'adresse proposée (souvent un conflit : elle est déjà utilisée).", "{who} refuses the offered address (often a conflict: it is already in use)."),
        _ => tf!("Message DHCP échangé avec {who}.", "DHCP message exchanged with {who}."),
    };
    true
}

// ---------------------------------------------------------------- HTTP

/// Reconnaît une requête ou une réponse HTTP en clair (méthode, adresse, code, hôte) ; renvoie `false` si ce n'est pas du HTTP.
fn http(d: &mut Dissected, p: &[u8]) -> bool {
    const METHODS: [&str; 9] = ["GET ", "POST ", "PUT ", "DELETE ", "HEAD ", "OPTIONS ", "PATCH ", "CONNECT ", "TRACE "];
    let head_end = p.windows(4).position(|w| w == b"\r\n\r\n").unwrap_or(p.len().min(2000));
    let head = String::from_utf8_lossy(&p[..head_end.min(p.len())]).into_owned();
    let first = head.lines().next().unwrap_or("");
    let is_request = METHODS.iter().any(|m| first.starts_with(m)) && first.contains(" HTTP/");
    let is_response = first.starts_with("HTTP/1.") || first.starts_with("HTTP/2");
    if !is_request && !is_response {
        return false;
    }
    let header = |name: &str| {
        head.lines().skip(1).find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.trim().eq_ignore_ascii_case(name).then(|| v.trim().to_string())
        })
    };
    let mut layer = Layer::new(tr("HTTP (non chiffré)", "HTTP (unencrypted)"));
    layer.add(if is_request { tr("Requête", "Request") } else { tr("Réponse", "Response") }, first);
    for name in ["Host", "User-Agent", "Content-Type", "Content-Length", "Server", "Location", "Cookie", "Authorization"] {
        if let Some(v) = header(name) {
            let shown = if matches!(name, "Cookie" | "Authorization") { tf!("{} (envoyé en clair : visible par tous)", "{} (sent in clear text: visible to everyone)", v.chars().take(60).collect::<String>()) } else { v };
            layer.add(name, shown);
        }
    }
    d.layers.push(layer);
    d.proto = "HTTP".into();
    d.facts.protos.push("http");
    d.info = first.to_string();
    if let Some(host) = header("Host") {
        d.facts.names.push(host);
    }
    let host = header("Host").unwrap_or_else(|| d.dst.clone());
    if is_request {
        let mut parts = first.split_whitespace();
        let (method, path) = (parts.next().unwrap_or(""), parts.next().unwrap_or("/"));
        let action = match method {
            "GET" => tr("demande la page", "requests the page"),
            "POST" => tr("envoie des données au formulaire", "sends data to the form"),
            "PUT" | "PATCH" => tr("modifie la ressource", "modifies the resource"),
            "DELETE" => tr("demande la suppression de", "requests the deletion of"),
            "HEAD" => tr("demande les informations (sans le contenu) de", "requests the information (without the content) of"),
            _ => "interroge",
        };
        d.explain = tf!(
            "{} {action} « {path} » du site {host}. Ce trafic HTTP n'est pas chiffré : toute personne sur le chemin peut lire la demande{}.", "{} {action} “{path}” of the site {host}. This HTTP traffic is not encrypted: anyone on the path can read the request{}.",
            d.src,
            if header("Cookie").is_some() || header("Authorization").is_some() { tr(", y compris ses identifiants", ", including its credentials") } else { "" }
        );
    } else {
        let code = first.split_whitespace().nth(1).unwrap_or("");
        let meaning = match code {
            "200" => tr("la demande a réussi", "the request succeeded"),
            "301" | "302" | "307" | "308" => tr("la page a changé d'adresse (redirection)", "the page has moved (redirect)"),
            "304" => tr("la version déjà en mémoire est toujours valable", "the cached version is still valid"),
            "401" | "403" => tr("l'accès est refusé", "access is denied"),
            "404" => tr("la page n'existe pas", "the page does not exist"),
            "500" | "502" | "503" => tr("le serveur a rencontré une erreur", "the server hit an error"),
            _ => tr("voir le code HTTP", "see the HTTP code"),
        };
        d.explain = tf!("{} répond « {} » à {} : {meaning}. Ce trafic HTTP n'est pas chiffré.", "{} answers “{}” to {}: {meaning}. This HTTP traffic is not encrypted.", d.src, first, d.dst);
    }
    readable(d, p);
    true
}

// ---------------------------------------------------------------- TLS

/// Nom d'une version de TLS d'après son code (1.0 à 1.3).
fn tls_version(v: u16) -> &'static str {
    match v {
        0x0304 => "TLS 1.3",
        0x0303 => "TLS 1.2",
        0x0302 => "TLS 1.1",
        0x0301 => "TLS 1.0",
        0x0300 => "SSL 3.0",
        _ => "TLS",
    }
}

/// Nom d'une suite de chiffrement TLS d'après son code (le code en hexadécimal si elle est rare).
fn cipher_name(c: u16) -> String {
    match c {
        0x1301 => "TLS_AES_128_GCM_SHA256".into(),
        0x1302 => "TLS_AES_256_GCM_SHA384".into(),
        0x1303 => "TLS_CHACHA20_POLY1305_SHA256".into(),
        0xc02b => "ECDHE_ECDSA_AES128_GCM_SHA256".into(),
        0xc02c => "ECDHE_ECDSA_AES256_GCM_SHA384".into(),
        0xc02f => "ECDHE_RSA_AES128_GCM_SHA256".into(),
        0xc030 => "ECDHE_RSA_AES256_GCM_SHA384".into(),
        0xcca8 | 0xcca9 => "ECDHE_CHACHA20_POLY1305".into(),
        other => format!("0x{other:04x}"),
    }
}

/// Reconnaît un enregistrement TLS (poignée de main, alerte, données chiffrées) ; renvoie `false` si ce n'est pas du TLS.
fn tls(d: &mut Dissected, p: &[u8]) -> bool {
    let (Some(&kind), Some(version), Some(len)) = (p.first(), be16(p, 1), be16(p, 3)) else { return false };
    if !(0x14..=0x17).contains(&kind) || !(0x0300..=0x0304).contains(&version) || usize::from(len) > 18_432 {
        return false;
    }
    let mut layer = Layer::new(tr("TLS (chiffrement)", "TLS (encryption)"));
    layer.add(tr("Type d'enregistrement", "Record type"), match kind {
        0x14 => tr("changement de chiffrement", "change cipher spec"),
        0x15 => "alerte",
        0x16 => tr("négociation (handshake)", "handshake"),
        _ => tr("données chiffrées", "encrypted data"),
    });
    layer.add(tr("Version annoncée", "Announced version"), tls_version(version)).add(tr("Longueur", "Length"), tf!("{len} octets", "{len} bytes"));
    d.proto = "TLS".into();
    d.facts.protos.push("tls");
    let body = p.get(5..).unwrap_or(&[]);
    match kind {
        0x17 => {
            d.info = tf!("Données chiffrées ({len} octets)", "Encrypted data ({len} bytes)");
            d.explain = tf!("{} échange des données chiffrées (TLS) avec {} : leur contenu est illisible, seul leur volume est visible.", "{} exchanges encrypted data (TLS) with {}: its content is unreadable, only its volume is visible.", d.src, d.dst);
        }
        0x15 => {
            d.info = tr("Alerte TLS", "TLS alert").into();
            d.explain = tf!("{} envoie une alerte TLS : fin normale de la session ou erreur de négociation (certificat, version…).", "{} sends a TLS alert: normal end of the session or negotiation error (certificate, version…).", d.src);
        }
        0x14 => {
            d.info = tr("Changement de chiffrement", "Change cipher spec").into();
            d.explain = tf!("{} indique que la suite des échanges sera chiffrée.", "{} indicates that the rest of the exchange will be encrypted.", d.src);
        }
        _ => {
            let hs = body.first().copied().unwrap_or(0);
            let hs_name = match hs {
                1 => "Client Hello",
                2 => "Server Hello",
                4 => tr("Nouveau ticket de session", "New session ticket"),
                8 => tr("Extensions chiffrées", "Encrypted extensions"),
                11 => tr("Certificat", "Certificate"),
                12 => tr("Échange de clé serveur", "Server key exchange"),
                13 => tr("Demande de certificat client", "Client certificate request"),
                14 => tr("Server Hello terminé", "Server Hello done"),
                15 => tr("Vérification du certificat", "Certificate verify"),
                16 => tr("Échange de clé client", "Client key exchange"),
                20 => tr("Terminé (Finished)", "Finished"),
                _ => tr("message de négociation chiffré", "encrypted handshake message"),
            };
            layer.add(tr("Message de négociation", "Handshake message"), hs_name);
            d.info = format!("{} {hs_name}", tls_version(version));
            d.explain = tf!("{} négocie une connexion chiffrée avec {} (étape « {hs_name} »).", "{} negotiates an encrypted connection with {} (step “{hs_name}”).", d.src, d.dst);
            if hs == 1 || hs == 2 {
                tls_hello(d, &mut layer, hs == 1, body);
            }
        }
    }
    d.layers.push(layer);
    true
}

/// Lit un ClientHello ou un ServerHello : version, nom du site demandé (SNI), protocoles et suite de chiffrement choisie.
fn tls_hello(d: &mut Dissected, layer: &mut Layer, client: bool, b: &[u8]) {
    // b : type(1) longueur(3) version(2) aléa(32) id de session(1+n) …
    let mut o = 4 + 2 + 32;
    let Some(&sid) = b.get(o) else { return };
    o += 1 + usize::from(sid);
    let mut version = be16(b, 4).unwrap_or(0x0303);
    let mut sni = None;
    let mut alpn = Vec::new();
    if client {
        let Some(cs_len) = be16(b, o) else { return };
        let suites: Vec<String> = b.get(o + 2..o + 2 + usize::from(cs_len)).unwrap_or(&[]).chunks_exact(2).map(|c| cipher_name(u16::from_be_bytes([c[0], c[1]]))).take(40).collect();
        layer.add(tr("Suites de chiffrement proposées", "Cipher suites offered"), tf!("{} (ex. {})", "{} (e.g. {})", suites.len(), suites.iter().take(3).cloned().collect::<Vec<_>>().join(", ")));
        o += 2 + usize::from(cs_len);
        let Some(&comp) = b.get(o) else { return };
        o += 1 + usize::from(comp);
    } else {
        let Some(c) = be16(b, o) else { return };
        layer.add(tr("Suite de chiffrement choisie", "Cipher suite chosen"), cipher_name(c));
        o += 3;
    }
    let Some(ext_len) = be16(b, o) else { return };
    o += 2;
    let end = (o + usize::from(ext_len)).min(b.len());
    while o + 4 <= end {
        let (kind, len) = (be16(b, o).unwrap_or(0), usize::from(be16(b, o + 2).unwrap_or(0)));
        let Some(v) = b.get(o + 4..o + 4 + len) else { break };
        match kind {
            0 if client && v.len() > 5 => {
                let n = usize::from(be16(v, 3).unwrap_or(0));
                sni = v.get(5..5 + n).map(|s| String::from_utf8_lossy(s).into_owned());
            }
            43 if client && !v.is_empty() => {
                if let Some(best) = v[1..].chunks_exact(2).map(|c| u16::from_be_bytes([c[0], c[1]])).filter(|v| (0x0300..=0x0304).contains(v)).max() {
                    version = best;
                }
            }
            43 if !client && v.len() == 2 => version = u16::from_be_bytes([v[0], v[1]]),
            16 if v.len() > 2 => {
                let mut a = 2;
                while a < v.len() {
                    let l = usize::from(v[a]);
                    alpn.push(String::from_utf8_lossy(v.get(a + 1..a + 1 + l).unwrap_or(&[])).into_owned());
                    a += 1 + l;
                }
            }
            _ => {}
        }
        o += 4 + len;
    }
    layer.add(tr("Version négociée", "Negotiated version"), tls_version(version));
    if !alpn.is_empty() {
        layer.add(tr("Protocoles applicatifs (ALPN)", "Application protocols (ALPN)"), alpn.join(", "));
    }
    if client {
        match sni {
            Some(name) => {
                layer.add(tr("Nom du site demandé (SNI)", "Requested site name (SNI)"), &name);
                d.info = tf!("{} Client Hello (SNI : {name})", "{} Client Hello (SNI: {name})", tls_version(version));
                d.explain = tf!("{} démarre une connexion chiffrée ({}) vers « {name} ». Le nom du site est visible même si le contenu est chiffré.", "{} starts an encrypted connection ({}) to “{name}”. The site name is visible even though the content is encrypted.", d.src, tls_version(version));
                d.facts.names.push(name);
            }
            None => {
                d.info = format!("{} Client Hello", tls_version(version));
                d.explain = tf!("{} démarre une connexion chiffrée ({}) avec {}.", "{} starts an encrypted connection ({}) with {}.", d.src, tls_version(version), d.dst);
            }
        }
    } else {
        d.info = format!("{} Server Hello", tls_version(version));
        d.explain = tf!("{} accepte la connexion chiffrée ({}) demandée par {}.", "{} accepts the encrypted connection ({}) requested by {}.", d.src, tls_version(version), d.dst);
    }
}

#[cfg(test)]
mod tests {
    use super::super::dissect::tests::{eth, ipv4, tcp, udp, A, B};
    use super::super::dissect::dissect;

    fn dns_query(name: &str, kind: u16) -> Vec<u8> {
        let mut m = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in name.split('.') {
            m.push(label.len() as u8);
            m.extend(label.as_bytes());
        }
        m.push(0);
        m.extend(kind.to_be_bytes());
        m.extend([0, 1]);
        m
    }

    fn dns_response(name: &str, ip: [u8; 4], rcode: u8) -> Vec<u8> {
        let mut m = dns_query(name, 1);
        m[2] = 0x81;
        m[3] = 0x80 | rcode;
        if rcode == 0 {
            m[7] = 1;
            m.extend([0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0x01, 0x2c, 0, 4]);
            m.extend(ip);
        }
        m
    }

    #[test]
    fn dns_query_and_response_are_translated() {
        let q = dissect(1, &eth(0x0800, &ipv4(17, A, B, &udp(51000, 53, &dns_query("www.example.com", 1)))));
        assert_eq!(q.proto, "DNS");
        assert_eq!(q.info, "Requête DNS 0x1234 A www.example.com");
        assert!(q.explain.contains("demande à 93.184.216.34 l'adresse") && q.explain.contains("www.example.com"));
        assert_eq!(q.facts.names, ["www.example.com"]);
        let r = dissect(1, &eth(0x0800, &ipv4(17, B, A, &udp(53, 51000, &dns_response("www.example.com", [1, 2, 3, 4], 0)))));
        assert!(r.info.contains("www.example.com → A 1.2.3.4"));
        assert!(r.explain.contains("correspond à A 1.2.3.4"));
        let layer = r.layers.last().unwrap();
        assert!(layer.fields.iter().any(|(k, v)| k == "Réponse" && v.contains("valable 300 s")));
    }

    #[test]
    fn nxdomain_mentions_dns_filtering() {
        let r = dissect(1, &eth(0x0800, &ipv4(17, B, A, &udp(53, 51000, &dns_response("pub.example", [0; 4], 3)))));
        assert!(r.info.contains("n'existe pas (NXDOMAIN)"));
        assert!(r.explain.contains("Pi-hole"));
    }

    #[test]
    fn dns_garbage_is_not_mistaken_for_dns() {
        let p = dissect(1, &eth(0x0800, &ipv4(17, A, B, &udp(51000, 53, &[1, 2, 3]))));
        assert_eq!(p.proto, "UDP");
        // boucle de compression : le nom pointe sur lui-même
        let mut m = vec![0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0, 12, 0, 1, 0, 1];
        m[12] = 0xc0;
        let p = dissect(1, &eth(0x0800, &ipv4(17, A, B, &udp(51000, 53, &m))));
        assert_eq!(p.proto, "UDP");
    }

    #[test]
    fn http_request_response_and_secrets_are_flagged() {
        let req = b"GET /index.html HTTP/1.1\r\nHost: example.com\r\nCookie: session=abc\r\n\r\n";
        let p = dissect(1, &eth(0x0800, &ipv4(6, A, B, &tcp(50000, 80, 0x18, req))));
        assert_eq!(p.proto, "HTTP");
        assert_eq!(p.info, "GET /index.html HTTP/1.1");
        assert!(p.explain.contains("demande la page « /index.html » du site example.com"));
        assert!(p.explain.contains("y compris ses identifiants"));
        assert_eq!(p.facts.names, ["example.com"]);
        assert!(p.text.unwrap().contains("Host: example.com"));
        let resp = b"HTTP/1.1 404 Not Found\r\nServer: x\r\n\r\n";
        let p = dissect(1, &eth(0x0800, &ipv4(6, B, A, &tcp(80, 50000, 0x18, resp))));
        assert!(p.explain.contains("la page n'existe pas"));
    }

    fn client_hello(sni: &str) -> Vec<u8> {
        let mut ext = Vec::new();
        let host = sni.as_bytes();
        let mut sni_ext = Vec::new();
        sni_ext.extend(((host.len() + 3) as u16).to_be_bytes());
        sni_ext.push(0);
        sni_ext.extend((host.len() as u16).to_be_bytes());
        sni_ext.extend(host);
        ext.extend([0, 0]);
        ext.extend((sni_ext.len() as u16).to_be_bytes());
        ext.extend(&sni_ext);
        ext.extend([0, 43, 0, 3, 2, 3, 4]); // supported_versions : TLS 1.3
        let mut body = vec![3, 3];
        body.extend([7u8; 32]);
        body.push(0);
        body.extend([0, 4, 0x13, 0x01, 0xc0, 0x2f]);
        body.extend([1, 0]);
        body.extend((ext.len() as u16).to_be_bytes());
        body.extend(&ext);
        let mut hs = vec![1, 0, (body.len() >> 8) as u8, body.len() as u8];
        hs.extend(&body);
        let mut rec = vec![0x16, 3, 1];
        rec.extend((hs.len() as u16).to_be_bytes());
        rec.extend(&hs);
        rec
    }

    #[test]
    fn tls_client_hello_reveals_the_site_name() {
        let p = dissect(1, &eth(0x0800, &ipv4(6, A, B, &tcp(50000, 443, 0x18, &client_hello("www.example.org")))));
        assert_eq!(p.proto, "TLS");
        assert_eq!(p.info, "TLS 1.3 Client Hello (SNI : www.example.org)");
        assert!(p.explain.contains("connexion chiffrée (TLS 1.3) vers « www.example.org »"));
        assert_eq!(p.facts.names, ["www.example.org"]);
        let layer = p.layers.last().unwrap();
        assert!(layer.fields.iter().any(|(k, v)| k.contains("SNI") && v == "www.example.org"));
        assert!(layer.fields.iter().any(|(k, v)| k.contains("Suites") && v.contains("TLS_AES_128_GCM_SHA256")));
    }

    #[test]
    fn tls_application_data_and_truncated_hello() {
        let data = [0x17, 3, 3, 0, 5, 1, 2, 3, 4, 5];
        let p = dissect(1, &eth(0x0800, &ipv4(6, A, B, &tcp(50000, 443, 0x18, &data))));
        assert!(p.info.starts_with("Données chiffrées") && p.explain.contains("illisible"));
        let hello = client_hello("x.example");
        for cut in 5..hello.len() {
            let _ = dissect(1, &eth(0x0800, &ipv4(6, A, B, &tcp(50000, 443, 0x18, &hello[..cut]))));
        }
    }

    #[test]
    fn dhcp_discover_and_offer() {
        let mut m = vec![0u8; 240];
        m[0] = 1;
        m[4..8].copy_from_slice(&0xdeadbeefu32.to_be_bytes());
        m[28..34].copy_from_slice(&[0xaa, 0xbb, 0xcc, 0x01, 0x02, 0x03]);
        m[236..240].copy_from_slice(&[0x63, 0x82, 0x53, 0x63]);
        m.extend([53, 1, 1, 12, 5]);
        m.extend(b"phone");
        m.push(255);
        let p = dissect(1, &eth(0x0800, &ipv4(17, [0, 0, 0, 0], [255, 255, 255, 255], &udp(68, 67, &m))));
        assert_eq!(p.proto, "DHCP");
        assert!(p.info.contains("Discover") && p.info.contains("0xdeadbeef"));
        assert!(p.explain.contains("phone (aa:bb:cc:01:02:03)") && p.explain.contains("cherche un serveur DHCP"));
        m[0] = 2;
        m[16..20].copy_from_slice(&[192, 168, 1, 50]);
        m[240] = 53;
        m[242] = 2;
        let p = dissect(1, &eth(0x0800, &ipv4(17, [192, 168, 1, 1], [255, 255, 255, 255], &udp(67, 68, &m))));
        assert!(p.explain.contains("propose l'adresse 192.168.1.50"));
    }

    #[test]
    fn ssh_banner_and_quic_are_recognised() {
        let p = dissect(1, &eth(0x0800, &ipv4(6, B, A, &tcp(22, 50000, 0x18, b"SSH-2.0-OpenSSH_9.6\r\n"))));
        assert_eq!(p.proto, "SSH");
        assert!(p.info.contains("OpenSSH_9.6"));
        let mut quic = vec![0xc3u8, 0, 0, 0, 1];
        quic.extend([9u8; 40]);
        let p = dissect(1, &eth(0x0800, &ipv4(17, A, B, &udp(50000, 443, &quic))));
        assert_eq!(p.proto, "QUIC");
        assert!(p.explain.contains("illisible") || p.explain.contains("chiffrées"));
    }

    #[test]
    fn plain_text_payload_is_exposed_binary_is_not() {
        let p = dissect(1, &eth(0x0800, &ipv4(17, A, B, &udp(5000, 6000, b"bonjour tout le monde"))));
        assert_eq!(p.text.as_deref(), Some("bonjour tout le monde"));
        let p = dissect(1, &eth(0x0800, &ipv4(17, A, B, &udp(5000, 6000, &[0u8, 1, 2, 3, 200, 201, 202, 250]))));
        assert!(p.text.is_none());
    }
}
