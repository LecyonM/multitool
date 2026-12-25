//! Découverte UPnP / SSDP : liste les appareils qui répondent à un appel `M-SEARCH` (box, TV, enceintes, imprimantes, NAS…).
//!
//! Les réponses SSDP arrivent en direct (unicast) sur le port d'envoi. Chaque appareil indique l'adresse (`LOCATION`) d'une
//! fiche XML qui donne son nom, son fabricant et son modèle ; cette fiche n'est lue que si elle se trouve **sur la machine qui
//! a répondu**, à une adresse locale : jamais de requête vers un autre hôte ou vers Internet à cause d'un paquet reçu.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use super::net::{self, Endpoint, Pace};

use multitool_core::i18n::tr;
use multitool_core::tf;

/// Adresse du groupe SSDP (remplaçable pour les essais).
pub const GROUP: &str = "239.255.255.250:1900";
/// Taille maximale d'une fiche lue.
const MAX_DESCRIPTION: u64 = 128 * 1024;
const MAX_REPLIES: usize = 4000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    pub source: IpAddr,
    pub location: Option<String>,
    pub server: String,
    /// Type annoncé (`ST` d'une réponse ou `NT` d'une annonce).
    pub kind: String,
    pub usn: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Description {
    pub friendly_name: Option<String>,
    pub manufacturer: Option<String>,
    pub model_name: Option<String>,
    pub model_number: Option<String>,
    pub model_description: Option<String>,
    pub device_type: Option<String>,
    pub presentation_url: Option<String>,
    pub services: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Device {
    pub source: IpAddr,
    pub location: Option<String>,
    pub server: String,
    pub uuid: Option<String>,
    pub kinds: BTreeSet<String>,
    pub description: Option<Description>,
}

/// Paquet `M-SEARCH` pour un type donné (`ssdp:all`, `upnp:rootdevice`…) ; `mx` est le délai maximal de réponse, en secondes.
pub fn search_packet(kind: &str, mx: u64) -> Vec<u8> {
    format!("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: {mx}\r\nST: {kind}\r\nUSER-AGENT: Multitool/1.0 UPnP/1.1\r\n\r\n").into_bytes()
}

fn clean(text: &str, max: usize) -> String {
    text.chars().filter(|c| !c.is_control()).take(max).collect::<String>().trim().to_string()
}

/// Lit une réponse (`HTTP/1.1 200 OK`) ou une annonce (`NOTIFY`) ; tout autre paquet (dont les `M-SEARCH` des autres machines) est ignoré.
pub fn parse_reply(data: &[u8], source: IpAddr) -> Option<Reply> {
    let text = std::str::from_utf8(data).ok().or_else(|| std::str::from_utf8(&data[..data.iter().position(|b| !b.is_ascii()).unwrap_or(data.len())]).ok())?;
    let mut lines = text.lines();
    let first = lines.next()?.trim();
    let is_answer = first.starts_with("HTTP/1.") && first.contains(" 200");
    if !is_answer && !first.starts_with("NOTIFY ") {
        return None;
    }
    let (mut location, mut server, mut kind, mut usn) = (None, String::new(), String::new(), String::new());
    for line in lines {
        let Some((key, value)) = line.split_once(':') else { continue };
        let value = value.trim();
        match key.trim().to_ascii_lowercase().as_str() {
            "location" | "al" => location = location.or_else(|| Some(clean(value, 400))).filter(|l: &String| !l.is_empty()),
            "server" => server = clean(value, 200),
            "st" | "nt" => kind = clean(value, 200),
            "usn" => usn = clean(value, 300),
            _ => {}
        }
    }
    if kind.is_empty() && usn.is_empty() {
        return None;
    }
    Some(Reply { source, location, server, kind, usn })
}

fn uuid_of(usn: &str) -> Option<String> {
    let rest = usn.strip_prefix("uuid:").or_else(|| usn.strip_prefix("UUID:"))?;
    let id = rest.split("::").next()?.trim();
    (!id.is_empty()).then(|| id.to_lowercase())
}

/// Réunit les réponses par appareil : même machine et même fiche (`LOCATION`), ou à défaut même identifiant.
pub fn group(replies: &[Reply]) -> Vec<Device> {
    let mut devices: BTreeMap<(IpAddr, String), Device> = BTreeMap::new();
    for reply in replies {
        let uuid = uuid_of(&reply.usn);
        let key = (reply.source, reply.location.clone().or_else(|| uuid.clone()).unwrap_or_else(|| reply.usn.clone()));
        let device = devices.entry(key).or_insert_with(|| Device { source: reply.source, location: reply.location.clone(), server: String::new(), uuid: None, kinds: BTreeSet::new(), description: None });
        if device.server.is_empty() {
            device.server = reply.server.clone();
        }
        if device.uuid.is_none() {
            device.uuid = uuid;
        }
        if !reply.kind.is_empty() && reply.kind != "ssdp:all" && reply.kind != "ssdp:alive" {
            device.kinds.insert(reply.kind.clone());
        }
    }
    devices.into_values().collect()
}

fn is_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_private() || v4.is_link_local() || v4.is_loopback(),
        IpAddr::V6(_) => false,
    }
}

/// L'adresse de la fiche, si elle peut être lue sans risque : `http://` seulement, hôte **identique** à la machine qui a
/// répondu, et adresse locale.
pub fn safe_location(location: &str, source: IpAddr) -> Option<String> {
    let rest = location.strip_prefix("http://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    if authority.contains('@') {
        return None;
    }
    let host = authority.rsplit_once(':').map(|(h, port)| if port.chars().all(|c| c.is_ascii_digit()) { h } else { authority }).unwrap_or(authority);
    let ip: IpAddr = host.parse().ok()?;
    (ip == source && is_local(ip)).then(|| location.to_string())
}

fn unescape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find('&') {
        out.push_str(&rest[..start]);
        let tail = &rest[start..];
        let Some(end) = tail.find(';').filter(|e| *e <= 8) else {
            out.push('&');
            rest = &tail[1..];
            continue;
        };
        let name = &tail[1..end];
        let replaced = match name {
            "lt" => Some('<'),
            "gt" => Some('>'),
            "amp" => Some('&'),
            "apos" => Some('\''),
            "quot" => Some('"'),
            _ => name.strip_prefix('#').and_then(|n| match n.strip_prefix(['x', 'X']) {
                Some(hex) => u32::from_str_radix(hex, 16).ok(),
                None => n.parse().ok(),
            })
            .and_then(char::from_u32),
        };
        match replaced {
            Some(c) => out.push(c),
            None => out.push_str(&tail[..=end]),
        }
        rest = &tail[end + 1..];
    }
    out.push_str(rest);
    out
}

/// Texte de la première balise `<name>…</name>` du document.
fn tag_text(xml: &str, name: &str) -> Option<String> {
    let open = format!("<{name}");
    let mut from = 0;
    while let Some(found) = xml[from..].find(&open) {
        let start = from + found + open.len();
        match xml[start..].chars().next() {
            Some('>') | Some(' ') | Some('\t') | Some('\r') | Some('\n') => {
                let body_start = start + xml[start..].find('>')? + 1;
                let body_end = body_start + xml[body_start..].find(&format!("</{name}>"))?;
                let text = clean(&unescape(xml[body_start..body_end].trim()), 160);
                return (!text.is_empty()).then_some(text);
            }
            _ => from = start,
        }
    }
    None
}

/// Lit la fiche XML d'un appareil UPnP : on ne garde que les champs du **premier** appareil (la racine), pas des appareils emboîtés.
pub fn parse_description(xml: &str) -> Option<Description> {
    if !xml.contains("<device") {
        return None;
    }
    let device_start = xml.find("<device>").or_else(|| xml.find("<device "))?;
    let after = &xml[device_start..];
    let own = &after[..after.find("<deviceList").unwrap_or(after.len())];
    let own = &own[..own.find("<serviceList").unwrap_or(own.len())];
    let description = Description {
        friendly_name: tag_text(own, "friendlyName"),
        manufacturer: tag_text(own, "manufacturer"),
        model_name: tag_text(own, "modelName"),
        model_number: tag_text(own, "modelNumber"),
        model_description: tag_text(own, "modelDescription"),
        device_type: tag_text(own, "deviceType"),
        presentation_url: tag_text(own, "presentationURL"),
        services: xml.matches("<serviceType>").count(),
    };
    (description != Description::default()).then_some(description)
}

/// Télécharge une fiche (délai de `timeout`, redirections refusées, 128 Kio au plus). Aucun proxy : c'est une machine du réseau local.
pub fn fetch_description(url: &str, timeout: Duration) -> Result<String, String> {
    let config = ureq::Agent::config_builder()
        .user_agent("Multitool/1.0 UPnP/1.1")
        .timeout_global(Some(timeout))
        .max_redirects(0)
        .proxy(None)
        .http_status_as_error(true)
        .build();
    let agent = ureq::Agent::new_with_config(config);
    let mut response = agent.get(url).call().map_err(|e| match e {
        ureq::Error::StatusCode(code) => tf!("erreur HTTP {code}", "HTTP error {code}"),
        ureq::Error::Timeout(_) => tr("délai dépassé", "timed out").to_string(),
        other => other.to_string(),
    })?;
    response.body_mut().with_config().limit(MAX_DESCRIPTION).read_to_string().map_err(|e| tf!("lecture impossible : {e}", "cannot read: {e}"))
}

/// Résultat d'une écoute SSDP.
pub struct Found {
    pub devices: Vec<Device>,
}

/// Appelle les appareils pendant `duration` puis, si `describe`, lit la fiche de chacun (en parallèle, 2 s au plus chacune).
pub fn scan(endpoints: &[Endpoint], dest: SocketAddr, duration: Duration, describe: bool) -> Result<Found, String> {
    let mx = (duration.as_secs() / 2).clamp(1, 3);
    let all = search_packet("ssdp:all", mx);
    let root = search_packet("upnp:rootdevice", mx);
    let half = duration / 4;
    let schedule = [(Duration::ZERO, all.clone()), (Duration::ZERO, root.clone()), (half.min(Duration::from_millis(1200)), all), (half.min(Duration::from_millis(1200)), root)];
    let mut replies: Vec<Reply> = Vec::new();
    // Les appareils répondent au hasard dans les `mx` secondes qui suivent : on attend un peu plus avant de conclure.
    let pace = Pace { min_run: Duration::from_secs(mx + 1).min(duration), idle: Duration::from_millis(1300) };
    net::exchange(endpoints, dest, &schedule, duration, Some(pace), |packet| {
        if replies.len() < MAX_REPLIES {
            if let Some(reply) = parse_reply(&packet.data, packet.from.ip()) {
                if !replies.contains(&reply) {
                    replies.push(reply);
                }
            }
        }
        Vec::new()
    })?;
    let mut devices = group(&replies);
    if describe {
        describe_all(&mut devices);
    }
    Ok(Found { devices })
}

fn describe_all(devices: &mut [Device]) {
    std::thread::scope(|scope| {
        for chunk in devices.chunks_mut(8) {
            let handles: Vec<_> = chunk
                .iter_mut()
                .map(|device| {
                    scope.spawn(move || {
                        let url = device.location.as_deref().and_then(|l| safe_location(l, device.source));
                        if let Some(url) = url {
                            if let Ok(xml) = fetch_description(&url, Duration::from_secs(2)) {
                                device.description = parse_description(&xml);
                            }
                        }
                    })
                })
                .collect();
            for handle in handles {
                let _ = handle.join();
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::{Ipv4Addr, TcpListener, UdpSocket};

    const LOCAL: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1));

    fn answer(location: &str, kind: &str, usn: &str) -> Vec<u8> {
        format!("HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=1800\r\nEXT:\r\nLOCATION: {location}\r\nSERVER: Linux/4.9 UPnP/1.0 MiniUPnPd/2.1\r\nST: {kind}\r\nUSN: {usn}\r\n\r\n").into_bytes()
    }

    const XML: &str = "<?xml version=\"1.0\"?><root xmlns=\"urn:schemas-upnp-org:device-1-0\"><specVersion><major>1</major></specVersion>\
        <device><deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType><friendlyName>Livebox &amp; Cie</friendlyName>\
        <manufacturer>Sagemcom</manufacturer><modelName>Livebox 6</modelName><modelNumber>SG6</modelNumber><presentationURL>http://192.168.1.1/</presentationURL>\
        <serviceList><service><serviceType>urn:schemas-upnp-org:service:Layer3Forwarding:1</serviceType></service></serviceList>\
        <deviceList><device><deviceType>urn:schemas-upnp-org:device:WANDevice:1</deviceType><friendlyName>WANDevice</friendlyName><manufacturer>Embarqué</manufacturer>\
        <serviceList><service><serviceType>urn:schemas-upnp-org:service:WANCommonInterfaceConfig:1</serviceType></service></serviceList></device></deviceList></device></root>";

    #[test]
    fn an_answer_is_read_and_other_packets_are_ignored() {
        let reply = parse_reply(&answer("http://192.168.1.1:5000/rootDesc.xml", "upnp:rootdevice", "uuid:abc-123::upnp:rootdevice"), LOCAL).unwrap();
        assert_eq!(reply.location.as_deref(), Some("http://192.168.1.1:5000/rootDesc.xml"));
        assert_eq!(reply.kind, "upnp:rootdevice");
        assert!(reply.server.contains("MiniUPnPd"));
        // Les appels de recherche des autres machines, du texte quelconque et des octets au hasard ne sont pas des réponses.
        assert!(parse_reply(&search_packet("ssdp:all", 2), LOCAL).is_none());
        assert!(parse_reply(b"bonjour", LOCAL).is_none());
        assert!(parse_reply(&[0xff, 0xfe, 0, 1, 2], LOCAL).is_none());
        assert!(parse_reply(b"HTTP/1.1 404 Not Found\r\nST: x\r\n\r\n", LOCAL).is_none());
        // Une annonce NOTIFY utilise NT à la place de ST.
        let notify = parse_reply(b"NOTIFY * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nNT: urn:schemas-upnp-org:device:MediaServer:1\r\nUSN: uuid:zzz::urn:schemas-upnp-org:device:MediaServer:1\r\nLOCATION: http://192.168.1.1/d.xml\r\n\r\n", LOCAL).unwrap();
        assert_eq!(notify.kind, "urn:schemas-upnp-org:device:MediaServer:1");
    }

    #[test]
    fn replies_of_the_same_description_make_one_device_with_all_its_types() {
        let location = "http://192.168.1.1:5000/rootDesc.xml";
        let replies: Vec<Reply> = [
            ("upnp:rootdevice", "uuid:abc::upnp:rootdevice"),
            ("urn:schemas-upnp-org:device:InternetGatewayDevice:1", "uuid:abc::urn:schemas-upnp-org:device:InternetGatewayDevice:1"),
            ("urn:schemas-upnp-org:service:WANIPConnection:1", "uuid:abc::urn:schemas-upnp-org:service:WANIPConnection:1"),
            ("ssdp:all", "uuid:abc"),
        ]
        .iter()
        .map(|(k, u)| parse_reply(&answer(location, k, u), LOCAL).unwrap())
        .collect();
        let mut other = parse_reply(&answer("http://192.168.1.9/d.xml", "upnp:rootdevice", "uuid:other::upnp:rootdevice"), IpAddr::V4(Ipv4Addr::new(192, 168, 1, 9))).unwrap();
        other.server = "TV".into();
        let mut all = replies;
        all.push(other);
        let devices = group(&all);
        assert_eq!(devices.len(), 2);
        let router = devices.iter().find(|d| d.source == LOCAL).unwrap();
        assert_eq!(router.kinds.len(), 3);
        assert_eq!(router.uuid.as_deref(), Some("abc"));
    }

    #[test]
    fn only_a_page_on_the_answering_local_machine_is_ever_fetched() {
        let source = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1));
        assert!(safe_location("http://192.168.1.1:5000/rootDesc.xml", source).is_some());
        assert!(safe_location("http://192.168.1.1/d.xml", source).is_some());
        assert!(safe_location("http://192.168.1.2/d.xml", source).is_none(), "autre machine du réseau");
        assert!(safe_location("http://169.254.169.254/latest/meta-data", IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))).is_none(), "métadonnées du nuage");
        assert!(safe_location("http://93.184.216.34/d.xml", IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))).is_none(), "adresse publique, même identique à l'émetteur");
        assert!(safe_location("https://192.168.1.1/d.xml", source).is_none(), "seulement http");
        assert!(safe_location("http://user@192.168.1.1/d.xml", source).is_none());
        assert!(safe_location("http://192.168.1.1@evil.example/d.xml", source).is_none());
        assert!(safe_location("http://router.local/d.xml", source).is_none(), "pas de nom à résoudre");
        assert!(safe_location("file:///etc/passwd", source).is_none());
        assert!(safe_location("http://127.0.0.1:8080/d.xml", IpAddr::V4(Ipv4Addr::LOCALHOST)).is_some(), "boucle locale : les essais");
    }

    #[test]
    fn a_description_gives_the_root_device_not_the_embedded_ones() {
        let d = parse_description(XML).unwrap();
        assert_eq!(d.friendly_name.as_deref(), Some("Livebox & Cie"));
        assert_eq!(d.manufacturer.as_deref(), Some("Sagemcom"));
        assert_eq!(d.model_name.as_deref(), Some("Livebox 6"));
        assert_eq!(d.model_number.as_deref(), Some("SG6"));
        assert_eq!(d.presentation_url.as_deref(), Some("http://192.168.1.1/"));
        assert_eq!(d.device_type.as_deref(), Some("urn:schemas-upnp-org:device:InternetGatewayDevice:1"));
        assert_eq!(d.services, 2);
        assert!(parse_description("<html>pas une fiche</html>").is_none());
        assert!(parse_description("").is_none());
        // Entités numériques et balises à attributs.
        let d = parse_description("<root><device><friendlyName lang=\"fr\">Caf&#233; &#x41;</friendlyName></device></root>").unwrap();
        assert_eq!(d.friendly_name.as_deref(), Some("Café A"));
        // Une balise de même début ne se confond pas (`modelNameX`).
        let d = parse_description("<root><device><modelNameX>non</modelNameX><modelName>oui</modelName></device></root>").unwrap();
        assert_eq!(d.model_name.as_deref(), Some("oui"));
    }

    #[test]
    fn garbage_descriptions_never_panic() {
        for text in ["<device>", "<device><friendlyName>", "<device><friendlyName>x", "<<<>>>&&&;;;<device>&#99999999999;", "<device><friendlyName>&amp</friendlyName>", "\u{0}<device>\u{0}"] {
            let _ = parse_description(text);
        }
        assert_eq!(unescape("a &amp b &lt; &#xZZ; &unknown; &"), "a &amp b < &#xZZ; &unknown; &");
    }

    /// Petit serveur HTTP : sert `body` une fois à chaque connexion.
    fn serve(body: &'static str) -> (u16, std::thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            listener.set_nonblocking(false).unwrap();
            if let Ok((mut stream, _)) = listener.accept() {
                let mut request = [0u8; 1024];
                let _ = stream.read(&mut request);
                let reply = format!("HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                let _ = stream.write_all(reply.as_bytes());
            }
        });
        (port, handle)
    }

    #[test]
    fn a_whole_scan_against_a_fake_router_names_it_from_its_description() {
        let (port, server) = serve(XML);
        let responder = UdpSocket::bind("127.0.0.1:0").unwrap();
        responder.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
        let address = responder.local_addr().unwrap();
        let location = format!("http://127.0.0.1:{port}/rootDesc.xml");
        let thread = std::thread::spawn(move || {
            let mut buffer = [0u8; 1500];
            while let Ok((n, from)) = responder.recv_from(&mut buffer) {
                let request = String::from_utf8_lossy(&buffer[..n]).to_string();
                assert!(request.starts_with("M-SEARCH * HTTP/1.1\r\n") && request.contains("MAN: \"ssdp:discover\""));
                let kind = if request.contains("ST: upnp:rootdevice") { "upnp:rootdevice" } else { "urn:schemas-upnp-org:device:InternetGatewayDevice:1" };
                let _ = responder.send_to(&answer(&location, kind, &format!("uuid:abc::{kind}")), from);
            }
        });
        let endpoints = net::endpoints(2, true).unwrap();
        let found = scan(&endpoints, address, Duration::from_secs(4), true).unwrap();
        assert_eq!(found.devices.len(), 1);
        let device = &found.devices[0];
        assert_eq!(device.kinds.len(), 2);
        assert_eq!(device.description.as_ref().unwrap().friendly_name.as_deref(), Some("Livebox & Cie"));
        drop(server);
        drop(thread);
    }

    #[test]
    fn without_description_the_device_is_still_listed() {
        let responder = UdpSocket::bind("127.0.0.1:0").unwrap();
        responder.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let address = responder.local_addr().unwrap();
        std::thread::spawn(move || {
            let mut buffer = [0u8; 1500];
            while let Ok((_, from)) = responder.recv_from(&mut buffer) {
                let _ = responder.send_to(&answer("http://203.0.113.9/evil.xml", "upnp:rootdevice", "uuid:evil::upnp:rootdevice"), from);
            }
        });
        let endpoints = net::endpoints(2, true).unwrap();
        let found = scan(&endpoints, address, Duration::from_secs(3), true).unwrap();
        assert_eq!(found.devices.len(), 1);
        assert!(found.devices[0].description.is_none(), "une adresse annoncée qui n'est pas celle de l'émetteur n'est jamais lue");
    }
}
