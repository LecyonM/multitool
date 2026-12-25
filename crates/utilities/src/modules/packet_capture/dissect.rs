//! Décodage d'un paquet brut : Ethernet (et VLAN), IPv4, IPv6, ARP, ICMP, TCP, UDP, puis les
//! protocoles applicatifs (voir `apps.rs`). Un paquet tronqué ou incohérent ne fait jamais paniquer :
//! on décode ce qui est lisible et on le signale.

use std::net::{Ipv4Addr, Ipv6Addr};

use super::apps;
use super::model::{mac_text, service_name, Dissected, Layer};

use multitool_core::i18n::tr;
use multitool_core::tf;

pub const LINK_NULL: i32 = 0;
pub const LINK_ETHERNET: i32 = 1;
pub const LINK_RAW_LINUX: i32 = 12;
pub const LINK_RAW_BSD: i32 = 14;
pub const LINK_RAW_IP: i32 = 101;
pub const LINK_LINUX_SLL: i32 = 113;
pub const LINK_LINUX_SLL2: i32 = 276;

/// Entier de 16 bits en gros-boutiste (ordre réseau) à la position `o`, ou `None` si les données sont trop courtes.
pub fn be16(d: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_be_bytes(d.get(o..o + 2)?.try_into().ok()?))
}

/// Entier de 32 bits en gros-boutiste (ordre réseau) à la position `o`, ou `None` si les données sont trop courtes.
pub fn be32(d: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_be_bytes(d.get(o..o + 4)?.try_into().ok()?))
}

/// Nom français du type de liaison d'une capture (Ethernet, IP brut, boucle locale…).
pub fn link_name(link: i32) -> String {
    match link {
        LINK_NULL => tr("Boucle locale (BSD)", "Loopback (BSD)").into(),
        LINK_ETHERNET => "Ethernet".into(),
        LINK_RAW_LINUX | LINK_RAW_BSD | LINK_RAW_IP => tr("IP brut", "Raw IP").into(),
        LINK_LINUX_SLL | LINK_LINUX_SLL2 => tr("Linux « any »", "Linux “any”").into(),
        other => tf!("type {other}", "type {other}"),
    }
}

/// Décode un paquet couche par couche (liaison, réseau, transport, application) ; ne plante jamais, même sur un paquet tronqué ou invalide.
pub fn dissect(link: i32, data: &[u8]) -> Dissected {
    let mut d = Dissected::default();
    let (ethertype, offset) = match link_layer(&mut d, link, data) {
        Some(found) => found,
        None => return d,
    };
    let rest = data.get(offset..).unwrap_or(&[]);
    match ethertype {
        0x0800 => ipv4(&mut d, rest),
        0x86dd => ipv6(&mut d, rest),
        0x0806 => arp(&mut d, rest),
        other => {
            d.proto = ethertype_name(other);
            d.info = tf!("Type Ethernet 0x{other:04x}, {} octets", "Ethernet type 0x{other:04x}, {} bytes", rest.len());
            d.explain = tf!("Trame de type {} : ce n'est pas du trafic IP classique.", "Frame of type {}: this is not ordinary IP traffic.", d.proto);
        }
    }
    d
}

/// Nom du protocole désigné par un champ EtherType inconnu du décodeur principal (LLDP, EAPOL, VLAN, PPPoE…).
fn ethertype_name(t: u16) -> String {
    match t {
        0x88cc => "LLDP".into(),
        0x888e => "EAPOL".into(),
        0x8100 | 0x88a8 => "VLAN".into(),
        0x8863 | 0x8864 => "PPPoE".into(),
        0x88e1 | 0x8912 => "Powerline".into(),
        other => format!("0x{other:04x}"),
    }
}

/// Renvoie le type de contenu et la position où il commence.
pub(super) fn link_layer(d: &mut Dissected, link: i32, data: &[u8]) -> Option<(u16, usize)> {
    let ip_by_version = |at: usize| match data.get(at)? >> 4 {
        4 => Some((0x0800, at)),
        6 => Some((0x86dd, at)),
        _ => None,
    };
    let found = match link {
        LINK_ETHERNET => ethernet(d, data),
        LINK_NULL => ip_by_version(4),
        LINK_RAW_LINUX | LINK_RAW_BSD | LINK_RAW_IP => ip_by_version(0),
        LINK_LINUX_SLL => be16(data, 14).map(|t| (t, 16)),
        LINK_LINUX_SLL2 => be16(data, 0).map(|t| (t, 20)),
        other => {
            d.proto = "?".into();
            d.info = tf!("Type de liaison {other} non pris en charge", "Link type {other} not supported");
            d.explain = tr("Ce type d'interface n'est pas encore décodé : seul le contenu brut est disponible.", "This interface type is not decoded yet: only the raw content is available.").into();
            return None;
        }
    };
    if found.is_none() {
        d.proto = tr("Trame", "Frame").into();
        d.info = tf!("Trame tronquée ou inconnue ({} octets)", "Truncated or unknown frame ({} bytes)", data.len());
        d.explain = tr("Paquet trop court ou de format inattendu : impossible de le décoder.", "Packet too short or in an unexpected format: it cannot be decoded.").into();
    }
    found
}

/// Décode l'en-tête Ethernet II (adresses MAC, type) et renvoie l'EtherType et le début des données.
fn ethernet(d: &mut Dissected, data: &[u8]) -> Option<(u16, usize)> {
    if data.len() < 14 {
        return None;
    }
    let (dst, src) = (&data[0..6], &data[6..12]);
    let mut layer = Layer::new("Ethernet II");
    layer.add(tr("Destination", "Destination"), mac_text(dst)).add(tr("Source", "Source"), mac_text(src));
    d.facts.protos.push("eth");
    d.facts.mac_src = src.try_into().ok();
    d.facts.mac_dst = dst.try_into().ok();
    d.src = mac_text(src);
    d.dst = if dst == [0xff; 6] { tr("Diffusion (ff:ff:ff:ff:ff:ff)", "Broadcast (ff:ff:ff:ff:ff:ff)").into() } else { mac_text(dst) };
    let mut ethertype = be16(data, 12)?;
    let mut offset = 14;
    while matches!(ethertype, 0x8100 | 0x88a8) {
        let tag = be16(data, offset)?;
        layer.add("VLAN", tf!("{} (priorité {})", "{} (priority {})", tag & 0x0fff, tag >> 13));
        ethertype = be16(data, offset + 2)?;
        offset += 4;
        d.facts.protos.push("vlan");
    }
    layer.add(tr("Type", "Type"), format!("{} (0x{ethertype:04x})", match ethertype {
        0x0800 => "IPv4".to_string(),
        0x86dd => "IPv6".to_string(),
        0x0806 => "ARP".to_string(),
        other => ethertype_name(other),
    }));
    d.layers.push(layer);
    if ethertype <= 1500 {
        // Trame 802.3 (longueur au lieu du type) : STP, LLC…
        d.proto = "802.3".into();
        d.info = tf!("Trame 802.3, {} octets", "802.3 frame, {} bytes", data.len() - offset);
        d.explain = if dst == [0x01, 0x80, 0xc2, 0, 0, 0] {
            tr("Message de spanning tree (STP) : les commutateurs évitent les boucles réseau.", "Spanning tree (STP) message: the switches avoid network loops.").into()
        } else {
            tr("Trame Ethernet de type 802.3 (ancien format), souvent du trafic de gestion entre équipements.", "Ethernet frame of type 802.3 (old format), often management traffic between devices.").into()
        };
        return None;
    }
    Some((ethertype, offset))
}

/// Nom du protocole IP d'après son numéro (6 = TCP, 17 = UDP…).
fn proto_name(n: u8) -> String {
    match n {
        1 => "ICMP".into(),
        2 => "IGMP".into(),
        6 => "TCP".into(),
        17 => "UDP".into(),
        41 => tr("IPv6 encapsulé", "Encapsulated IPv6").into(),
        47 => "GRE".into(),
        50 => "ESP".into(),
        51 => "AH".into(),
        58 => "ICMPv6".into(),
        89 => "OSPF".into(),
        112 => "VRRP".into(),
        132 => "SCTP".into(),
        other => tf!("Protocole IP {other}", "IP protocol {other}"),
    }
}

/// Décode un en-tête IPv4 (adresses, TTL, fragmentation) puis passe au transport.
fn ipv4(d: &mut Dissected, b: &[u8]) {
    let mut layer = Layer::new("IPv4");
    if b.len() < 20 || b[0] >> 4 != 4 {
        d.proto = "IPv4".into();
        d.info = tr("En-tête IPv4 tronqué", "Truncated IPv4 header").into();
        d.explain = tr("Paquet IPv4 incomplet (capture tronquée).", "Incomplete IPv4 packet (truncated capture).").into();
        return;
    }
    let ihl = usize::from(b[0] & 0x0f) * 4;
    let total = usize::from(be16(b, 2).unwrap_or(0));
    let end = if total >= ihl && total <= b.len() { total } else { b.len() };
    let (src, dst) = (Ipv4Addr::new(b[12], b[13], b[14], b[15]), Ipv4Addr::new(b[16], b[17], b[18], b[19]));
    let flags = b[6] >> 5;
    let frag = (u16::from(b[6] & 0x1f) << 8) | u16::from(b[7]);
    layer
        .add(tr("Version", "Version"), "4")
        .add(tr("Longueur de l'en-tête", "Header length"), tf!("{ihl} octets", "{ihl} bytes"))
        .add(tr("DSCP / ECN", "DSCP / ECN"), format!("0x{:02x}", b[1]))
        .add(tr("Longueur totale", "Total length"), tf!("{total} octets", "{total} bytes"))
        .add(tr("Identification", "Identification"), format!("0x{:04x}", be16(b, 4).unwrap_or(0)))
        .add(
            tr("Drapeaux", "Flags"),
            [(flags & 0b010 != 0, tr("ne pas fragmenter (DF)", "do not fragment (DF)")), (flags & 0b001 != 0, tr("d'autres fragments suivent (MF)", "more fragments follow (MF)"))]
                .iter()
                .filter(|(on, _)| *on)
                .map(|(_, t)| *t)
                .collect::<Vec<_>>()
                .join(", "),
        )
        .add(tr("Décalage du fragment", "Fragment offset"), frag.to_string())
        .add(tr("Durée de vie (TTL)", "Time to live (TTL)"), b[8].to_string())
        .add(tr("Protocole", "Protocol"), format!("{} ({})", proto_name(b[9]), b[9]))
        .add(tr("Somme de contrôle", "Checksum"), format!("0x{:04x}", be16(b, 10).unwrap_or(0)))
        .add(tr("Source", "Source"), src.to_string())
        .add(tr("Destination", "Destination"), dst.to_string());
    d.layers.push(layer);
    d.facts.protos.push("ip");
    d.facts.protos.push("ipv4");
    d.facts.ip_src = Some(src.into());
    d.facts.ip_dst = Some(dst.into());
    d.src = src.to_string();
    d.dst = dst.to_string();
    d.proto = proto_name(b[9]);
    if frag != 0 {
        d.info = tf!("Fragment IPv4 (suite d'un paquet découpé, décalage {frag})", "IPv4 fragment (continuation of a split packet, offset {frag})");
        d.explain = tf!("{src} envoie la suite d'un paquet trop gros, découpé en morceaux, à {dst}.", "{src} sends the rest of a packet that was too big, split into pieces, to {dst}.");
        return;
    }
    let payload = b.get(ihl.min(end)..end).unwrap_or(&[]);
    transport(d, b[9], payload);
}

/// Décode un en-tête IPv6 (adresses, limite de sauts) puis passe au transport.
fn ipv6(d: &mut Dissected, b: &[u8]) {
    if b.len() < 40 || b[0] >> 4 != 6 {
        d.proto = "IPv6".into();
        d.info = tr("En-tête IPv6 tronqué", "Truncated IPv6 header").into();
        d.explain = tr("Paquet IPv6 incomplet (capture tronquée).", "Incomplete IPv6 packet (truncated capture).").into();
        return;
    }
    let addr = |o: usize| {
        let mut a = [0u8; 16];
        a.copy_from_slice(&b[o..o + 16]);
        Ipv6Addr::from(a)
    };
    let (src, dst) = (addr(8), addr(24));
    let payload_len = usize::from(be16(b, 4).unwrap_or(0));
    let mut next = b[6];
    let mut offset = 40;
    // Saute les en-têtes d'extension les plus courants.
    while matches!(next, 0 | 43 | 60) && offset + 8 <= b.len() {
        let length = (usize::from(b[offset + 1]) + 1) * 8;
        next = b[offset];
        offset += length;
    }
    let mut layer = Layer::new("IPv6");
    layer
        .add(tr("Version", "Version"), "6")
        .add(tr("Classe de trafic", "Traffic class"), format!("0x{:02x}", ((b[0] & 0x0f) << 4) | (b[1] >> 4)))
        .add(tr("Longueur des données", "Payload length"), tf!("{payload_len} octets", "{payload_len} bytes"))
        .add(tr("En-tête suivant", "Next header"), format!("{} ({next})", proto_name(next)))
        .add(tr("Limite de sauts", "Hop limit"), b[7].to_string())
        .add(tr("Source", "Source"), src.to_string())
        .add(tr("Destination", "Destination"), dst.to_string());
    d.layers.push(layer);
    d.facts.protos.push("ip");
    d.facts.protos.push("ipv6");
    d.facts.ip_src = Some(src.into());
    d.facts.ip_dst = Some(dst.into());
    d.src = src.to_string();
    d.dst = dst.to_string();
    d.proto = proto_name(next);
    let end = if 40 + payload_len <= b.len() && payload_len > 0 { 40 + payload_len } else { b.len() };
    if next == 44 {
        d.info = tr("Fragment IPv6", "IPv6 fragment").into();
        d.explain = tf!("{src} envoie la suite d'un paquet trop gros, découpé en morceaux, à {dst}.", "{src} sends the rest of a packet that was too big, split into pieces, to {dst}.");
        return;
    }
    transport(d, next, b.get(offset.min(end)..end).unwrap_or(&[]));
}

/// Décode une requête ou une réponse ARP (qui possède quelle adresse).
fn arp(d: &mut Dissected, b: &[u8]) {
    d.proto = "ARP".into();
    d.facts.protos.push("arp");
    if b.len() < 28 {
        d.info = tr("Paquet ARP tronqué", "Truncated ARP packet").into();
        d.explain = tr("Paquet ARP incomplet.", "Incomplete ARP packet.").into();
        return;
    }
    let op = be16(b, 6).unwrap_or(0);
    let (smac, sip, tmac, tip) = (mac_text(&b[8..14]), Ipv4Addr::new(b[14], b[15], b[16], b[17]), mac_text(&b[18..24]), Ipv4Addr::new(b[24], b[25], b[26], b[27]));
    let mut layer = Layer::new(tr("ARP (résolution d'adresses)", "ARP (address resolution)"));
    layer
        .add(tr("Opération", "Operation"), match op {
            1 => tr("requête (qui a cette adresse IP ?)", "request (who has this IP address?)").to_string(),
            2 => tr("réponse (voici mon adresse MAC)", "reply (here is my MAC address)").to_string(),
            other => format!("{other}"),
        })
        .add(tr("MAC de l'émetteur", "Sender MAC"), &smac)
        .add(tr("IP de l'émetteur", "Sender IP"), sip.to_string())
        .add(tr("MAC de la cible", "Target MAC"), &tmac)
        .add(tr("IP de la cible", "Target IP"), tip.to_string());
    d.layers.push(layer);
    d.facts.ip_src = Some(sip.into());
    d.facts.ip_dst = Some(tip.into());
    match op {
        1 if sip == tip => {
            d.info = tf!("ARP gratuit : {sip} annonce sa présence ({smac})", "Gratuitous ARP: {sip} announces its presence ({smac})");
            d.explain = tf!("{sip} annonce son adresse MAC ({smac}) à tout le réseau local, souvent au démarrage ou après un changement.", "{sip} announces its MAC address ({smac}) to the whole local network, often at startup or after a change.");
        }
        1 => {
            d.info = tf!("Qui a {tip} ? Répondre à {sip}", "Who has {tip}? Reply to {sip}");
            d.explain = tf!("{sip} cherche quelle machine possède l'adresse {tip} sur le réseau local, pour pouvoir lui parler.", "{sip} is looking for which machine owns the address {tip} on the local network, so that it can talk to it.");
        }
        2 => {
            d.info = tf!("{sip} est à {smac}", "{sip} is at {smac}");
            d.explain = tf!("{sip} répond : mon adresse MAC est {smac}. Cela permet aux autres machines de lui envoyer du trafic.", "{sip} answers: my MAC address is {smac}. This lets the other machines send it traffic.");
        }
        _ => {
            d.info = tf!("ARP, opération {op}", "ARP, operation {op}");
            d.explain = tr("Message ARP peu courant.", "Unusual ARP message.").into();
        }
    }
}

/// Aiguille vers le décodeur TCP, UDP ou ICMP selon le numéro de protocole.
fn transport(d: &mut Dissected, number: u8, payload: &[u8]) {
    match number {
        6 => tcp(d, payload),
        17 => udp(d, payload),
        1 | 58 => icmp(d, number == 58, payload),
        other => {
            d.proto = proto_name(other);
            d.info = tf!("{}, {} octets", "{}, {} bytes", d.proto, payload.len());
            d.explain = tf!("{} envoie à {} un message {}.", "{} sends {} a message {}.", d.src, d.dst, d.proto);
        }
    }
}

/// Décode un segment TCP (ports, indicateurs, numéros de séquence, fenêtre) et tente de reconnaître l'application au-dessus.
fn tcp(d: &mut Dissected, b: &[u8]) {
    d.proto = "TCP".into();
    d.facts.protos.push("tcp");
    d.facts.transport = Some("tcp");
    if b.len() < 20 {
        d.info = tr("En-tête TCP tronqué", "Truncated TCP header").into();
        d.explain = tr("Segment TCP incomplet (capture tronquée).", "Incomplete TCP segment (truncated capture).").into();
        return;
    }
    let (sport, dport) = (be16(b, 0).unwrap_or(0), be16(b, 2).unwrap_or(0));
    let (seq, ack) = (be32(b, 4).unwrap_or(0), be32(b, 8).unwrap_or(0));
    let hlen = usize::from(b[12] >> 4) * 4;
    let flag_bits = b[13];
    let window = be16(b, 14).unwrap_or(0);
    let payload = b.get(hlen.min(b.len())..).unwrap_or(&[]);
    d.facts.sport = Some(sport);
    d.facts.dport = Some(dport);
    let names = [(0x02, "SYN"), (0x10, "ACK"), (0x01, "FIN"), (0x04, "RST"), (0x08, "PSH"), (0x20, "URG"), (0x40, "ECE"), (0x80, "CWR")];
    let flags: Vec<&str> = names.iter().filter(|(bit, _)| flag_bits & bit != 0).map(|(_, n)| *n).collect();
    let mut layer = Layer::new(tr("TCP (connexion)", "TCP (connection)"));
    layer
        .add(tr("Port source", "Source port"), port_text(sport))
        .add(tr("Port destination", "Destination port"), port_text(dport))
        .add(tr("Numéro de séquence", "Sequence number"), tf!("{seq} (valeur brute, non relative)", "{seq} (raw value, not relative)"))
        .add(tr("Numéro d'accusé", "Acknowledgement number"), ack.to_string())
        .add(tr("Longueur de l'en-tête", "Header length"), tf!("{hlen} octets", "{hlen} bytes"))
        .add(tr("Drapeaux", "Flags"), format!("{} (0x{flag_bits:02x})", flags.join(", ")))
        .add(tr("Fenêtre", "Window"), tf!("{window} octets", "{window} bytes"))
        .add(tr("Somme de contrôle", "Checksum"), format!("0x{:04x}", be16(b, 16).unwrap_or(0)));
    let mut mss = None;
    if hlen > 20 && b.len() >= hlen {
        let mut o = 20;
        while o < hlen {
            match b[o] {
                0 => break,
                1 => o += 1,
                kind => {
                    let len = usize::from(*b.get(o + 1).unwrap_or(&0)).max(2);
                    if kind == 2 && len == 4 {
                        mss = be16(b, o + 2);
                        layer.add(tr("Option MSS", "MSS option"), tf!("{} octets (taille maximale d'un segment)", "{} bytes (maximum segment size)", mss.unwrap_or(0)));
                    } else if kind == 3 && len == 3 {
                        layer.add(tr("Option échelle de fenêtre", "Window scale option"), format!("×{}", 1u32 << b.get(o + 2).copied().unwrap_or(0).min(14)));
                    } else if kind == 4 {
                        layer.add(tr("Option SACK", "SACK option"), tr("accusés sélectifs autorisés", "selective acknowledgements allowed"));
                    }
                    o += len;
                }
            }
        }
    }
    d.layers.push(layer);
    d.payload_len = payload.len();
    let service = service_name(dport).or_else(|| service_name(sport));
    d.info = format!(
        "{sport} → {dport} [{}] Seq={seq} Ack={ack} Win={window} Len={}{}",
        flags.join(", "),
        payload.len(),
        mss.map(|m| format!(" MSS={m}")).unwrap_or_default()
    );
    let (src, dst) = (d.src.clone(), d.dst.clone());
    let target = tf!("{dst}, port {dport}{}", "{dst}, port {dport}{}", service.map(|s| format!(" ({s})")).unwrap_or_default());
    let syn = flag_bits & 0x02 != 0;
    let ackf = flag_bits & 0x10 != 0;
    d.explain = if flag_bits & 0x04 != 0 {
        tf!("{src} refuse ou coupe brutalement la connexion avec {dst} (RST). Si c'est une réponse à une première demande, le port est fermé ou bloqué.", "{src} refuses or abruptly cuts the connection with {dst} (RST). If this is a reply to a first request, the port is closed or blocked.")
    } else if syn && !ackf {
        tf!("{src} demande à ouvrir une connexion vers {target} (étape 1 sur 3 de l'établissement).", "{src} asks to open a connection to {target} (step 1 of 3 of the setup).")
    } else if syn && ackf {
        tf!("{src} accepte la connexion demandée par {dst} (étape 2 sur 3).", "{src} accepts the connection requested by {dst} (step 2 of 3).")
    } else if flag_bits & 0x01 != 0 {
        tf!("{src} annonce la fin de la connexion avec {dst}.", "{src} announces the end of the connection with {dst}.")
    } else if payload.is_empty() {
        tf!("{src} confirme à {dst} la bonne réception des données (accusé de réception, sans contenu).", "{src} confirms to {dst} that the data arrived correctly (acknowledgement, no content).")
    } else {
        tf!("{src} envoie {} octets de données à {target}.", "{src} sends {} bytes of data to {target}.", payload.len())
    };
    if !payload.is_empty() {
        apps::tcp_payload(d, sport, dport, payload);
    }
}

/// Port suivi de son service courant entre parenthèses, si on le connaît.
fn port_text(port: u16) -> String {
    match service_name(port) {
        Some(name) => format!("{port} ({name})"),
        None => port.to_string(),
    }
}

/// Décode un datagramme UDP (ports, longueur) et tente de reconnaître l'application au-dessus.
fn udp(d: &mut Dissected, b: &[u8]) {
    d.proto = "UDP".into();
    d.facts.protos.push("udp");
    d.facts.transport = Some("udp");
    if b.len() < 8 {
        d.info = tr("En-tête UDP tronqué", "Truncated UDP header").into();
        d.explain = tr("Datagramme UDP incomplet (capture tronquée).", "Incomplete UDP datagram (truncated capture).").into();
        return;
    }
    let (sport, dport) = (be16(b, 0).unwrap_or(0), be16(b, 2).unwrap_or(0));
    let length = usize::from(be16(b, 4).unwrap_or(0));
    let end = if length >= 8 && length <= b.len() { length } else { b.len() };
    let payload = &b[8..end];
    d.facts.sport = Some(sport);
    d.facts.dport = Some(dport);
    let mut layer = Layer::new(tr("UDP (datagramme)", "UDP (datagram)"));
    layer
        .add(tr("Port source", "Source port"), port_text(sport))
        .add(tr("Port destination", "Destination port"), port_text(dport))
        .add(tr("Longueur", "Length"), tf!("{length} octets", "{length} bytes"))
        .add(tr("Somme de contrôle", "Checksum"), format!("0x{:04x}", be16(b, 6).unwrap_or(0)));
    d.layers.push(layer);
    d.payload_len = payload.len();
    d.info = format!("{sport} → {dport} Len={}", payload.len());
    let service = service_name(dport).or_else(|| service_name(sport));
    d.explain = tf!(
        "{} envoie {} octets à {}, port {dport}{} (UDP : sans connexion ni accusé de réception).", "{} sends {} bytes to {}, port {dport}{} (UDP: no connection and no acknowledgement).",
        d.src,
        payload.len(),
        d.dst,
        service.map(|s| format!(" ({s})")).unwrap_or_default()
    );
    apps::udp_payload(d, sport, dport, payload);
}

/// Décode un message ICMP ou ICMPv6 (type, code et sens courant : écho, destination injoignable…).
fn icmp(d: &mut Dissected, v6: bool, b: &[u8]) {
    d.proto = if v6 { "ICMPv6" } else { "ICMP" }.into();
    d.facts.protos.push(if v6 { "icmpv6" } else { "icmp" });
    d.facts.protos.push("icmp_any");
    if b.len() < 4 {
        d.info = tr("En-tête ICMP tronqué", "Truncated ICMP header").into();
        d.explain = tr("Message ICMP incomplet.", "Incomplete ICMP message.").into();
        return;
    }
    let (kind, code) = (b[0], b[1]);
    let echo_id = be16(b, 4).unwrap_or(0);
    let echo_seq = be16(b, 6).unwrap_or(0);
    let (src, dst) = (d.src.clone(), d.dst.clone());
    let (name, explain) = if !v6 {
        match kind {
            8 => (tr("Echo (ping) : requête", "Echo (ping): request").to_string(), tf!("{src} envoie un ping à {dst} pour savoir s'il répond.", "{src} pings {dst} to find out whether it answers.")),
            0 => (tr("Echo (ping) : réponse", "Echo (ping): reply").to_string(), tf!("{src} répond au ping de {dst} : la machine est joignable.", "{src} answers the ping of {dst}: the machine is reachable.")),
            3 => (
                tf!("Destination injoignable : {}", "Destination unreachable: {}", match code {
                    0 => tr("réseau", "network"),
                    1 => "machine",
                    2 => "protocole",
                    3 => tr("port fermé", "port closed"),
                    4 => tr("fragmentation requise", "fragmentation required"),
                    9 | 10 | 13 => tr("interdit par un pare-feu", "forbidden by a firewall"),
                    _ => tr("autre raison", "other reason"),
                }),
                tf!("{src} prévient {dst} que sa demande n'a pas pu aboutir ({}).", "{src} warns {dst} that its request could not be completed ({}).", match code {
                    3 => tr("aucun programme n'écoute sur ce port", "no program is listening on this port"),
                    1 => tr("la machine est introuvable", "the machine cannot be found"),
                    9 | 10 | 13 => tr("un pare-feu l'interdit", "a firewall forbids it"),
                    _ => tr("voir le code ICMP", "see the ICMP code")
                }),
            ),
            11 => (tr("Délai dépassé (TTL)", "Time exceeded (TTL)").to_string(), tf!("{src} signale que le paquet de {dst} a expiré en route (typique d'un traceroute ou d'une boucle).", "{src} reports that the packet of {dst} expired on the way (typical of a traceroute or a loop).")),
            5 => (tr("Redirection de route", "Route redirect").to_string(), tf!("{src} indique à {dst} un meilleur chemin pour joindre sa destination.", "{src} tells {dst} a better path to reach its destination.")),
            other => (tf!("ICMP type {other} code {code}", "ICMP type {other} code {code}"), tf!("{src} envoie à {dst} un message de contrôle ICMP (type {other}).", "{src} sends {dst} an ICMP control message (type {other}).")),
        }
    } else {
        match kind {
            128 => (tr("Echo (ping) : requête", "Echo (ping): request").to_string(), tf!("{src} envoie un ping à {dst}.", "{src} pings {dst}.")),
            129 => (tr("Echo (ping) : réponse", "Echo (ping): reply").to_string(), tf!("{src} répond au ping de {dst}.", "{src} answers the ping of {dst}.")),
            133 => (tr("Sollicitation de routeur", "Router solicitation").to_string(), tf!("{src} cherche un routeur IPv6 sur le réseau.", "{src} is looking for an IPv6 router on the network.")),
            134 => (tr("Annonce de routeur", "Router advertisement").to_string(), tf!("{src} annonce sa présence de routeur IPv6 et la configuration du réseau.", "{src} announces its presence as an IPv6 router and the network configuration.")),
            135 => (tr("Sollicitation de voisin", "Neighbour solicitation").to_string(), tf!("{src} cherche l'adresse MAC de la machine IPv6 voisine (équivalent d'ARP).", "{src} is looking for the MAC address of the neighbouring IPv6 machine (equivalent of ARP).")),
            136 => (tr("Annonce de voisin", "Neighbour advertisement").to_string(), tf!("{src} indique son adresse MAC (équivalent d'une réponse ARP).", "{src} gives its MAC address (equivalent of an ARP reply).")),
            1 => (tr("Destination injoignable", "Destination unreachable").to_string(), tf!("{src} prévient {dst} que sa demande n'a pas pu aboutir.", "{src} warns {dst} that its request could not be completed.")),
            3 => (tr("Délai dépassé", "Time exceeded").to_string(), tf!("{src} signale que le paquet de {dst} a expiré en route.", "{src} reports that the packet of {dst} expired on the way.")),
            130 | 131 | 143 => (tr("MLD (groupes multicast)", "MLD (multicast groups)").to_string(), tf!("{src} gère son appartenance à des groupes multicast IPv6.", "{src} manages its membership of IPv6 multicast groups.")),
            other => (tf!("ICMPv6 type {other} code {code}", "ICMPv6 type {other} code {code}"), tf!("{src} envoie à {dst} un message de contrôle ICMPv6.", "{src} sends {dst} an ICMPv6 control message.")),
        }
    };
    let mut layer = Layer::new(if v6 { "ICMPv6" } else { "ICMP" });
    layer.add(tr("Type", "Type"), kind.to_string()).add(tr("Code", "Code"), code.to_string()).add(tr("Signification", "Meaning"), &name);
    let is_echo = (!v6 && (kind == 8 || kind == 0)) || (v6 && (kind == 128 || kind == 129));
    if is_echo {
        layer.add(tr("Identifiant", "Identifier"), echo_id.to_string()).add(tr("Numéro de séquence", "Sequence number"), echo_seq.to_string());
        d.info = format!("{name} id={echo_id} seq={echo_seq}");
    } else {
        d.info = name;
    }
    d.layers.push(layer);
    d.explain = explain;
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub fn eth(ethertype: u16, payload: &[u8]) -> Vec<u8> {
        let mut v = vec![0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
        v.extend(ethertype.to_be_bytes());
        v.extend(payload);
        v
    }

    pub fn ipv4(proto: u8, src: [u8; 4], dst: [u8; 4], payload: &[u8]) -> Vec<u8> {
        let total = (20 + payload.len()) as u16;
        let mut v = vec![0x45, 0, 0, 0, 0x12, 0x34, 0x40, 0, 64, proto, 0, 0];
        v[2..4].copy_from_slice(&total.to_be_bytes());
        v.extend(src);
        v.extend(dst);
        v.extend(payload);
        v
    }

    pub fn udp(sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend(sport.to_be_bytes());
        v.extend(dport.to_be_bytes());
        v.extend(((8 + payload.len()) as u16).to_be_bytes());
        v.extend([0, 0]);
        v.extend(payload);
        v
    }

    pub fn tcp(sport: u16, dport: u16, flags: u8, payload: &[u8]) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend(sport.to_be_bytes());
        v.extend(dport.to_be_bytes());
        v.extend(1000u32.to_be_bytes());
        v.extend(2000u32.to_be_bytes());
        v.extend([0x50, flags]);
        v.extend(64240u16.to_be_bytes());
        v.extend([0, 0, 0, 0]);
        v.extend(payload);
        v
    }

    pub const A: [u8; 4] = [192, 168, 1, 10];
    pub const B: [u8; 4] = [93, 184, 216, 34];

    #[test]
    fn tcp_handshake_is_explained_step_by_step() {
        let syn = dissect(1, &eth(0x0800, &ipv4(6, A, B, &tcp(50000, 443, 0x02, &[]))));
        assert_eq!(syn.proto, "TCP");
        assert_eq!((syn.src.as_str(), syn.dst.as_str()), ("192.168.1.10", "93.184.216.34"));
        assert!(syn.info.contains("50000 → 443 [SYN]"));
        assert!(syn.explain.contains("demande à ouvrir une connexion") && syn.explain.contains("HTTPS"));
        let synack = dissect(1, &eth(0x0800, &ipv4(6, B, A, &tcp(443, 50000, 0x12, &[]))));
        assert!(synack.explain.contains("accepte la connexion"));
        let rst = dissect(1, &eth(0x0800, &ipv4(6, B, A, &tcp(443, 50000, 0x04, &[]))));
        assert!(rst.explain.contains("coupe brutalement"));
        let data = dissect(1, &eth(0x0800, &ipv4(6, A, B, &tcp(50000, 9999, 0x18, b"xyz"))));
        assert!(data.explain.contains("envoie 3 octets"));
        assert_eq!(data.facts.dport, Some(9999));
    }

    #[test]
    fn layers_list_decoded_fields() {
        let p = dissect(1, &eth(0x0800, &ipv4(17, A, B, &udp(5000, 6000, b"hi"))));
        let names: Vec<&str> = p.layers.iter().map(|l| l.name.as_str()).collect();
        assert_eq!(names, ["Ethernet II", "IPv4", "UDP (datagramme)"]);
        let ip = &p.layers[1];
        assert!(ip.fields.iter().any(|(k, v)| k == "Durée de vie (TTL)" && v == "64"));
        assert!(ip.fields.iter().any(|(k, v)| k == "Drapeaux" && v.contains("DF")));
        assert_eq!(p.payload_len, 2);
        assert!(p.facts.has("ipv4") && p.facts.has("udp") && !p.facts.has("tcp"));
    }

    #[test]
    fn arp_request_and_reply_read_in_plain_french() {
        let mut req = vec![0, 1, 8, 0, 6, 4, 0, 1];
        req.extend([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
        req.extend(A);
        req.extend([0; 6]);
        req.extend([192, 168, 1, 1]);
        let p = dissect(1, &eth(0x0806, &req));
        assert_eq!(p.proto, "ARP");
        assert_eq!(p.info, "Qui a 192.168.1.1 ? Répondre à 192.168.1.10");
        assert!(p.explain.contains("cherche quelle machine possède"));
        req[7] = 2;
        let p = dissect(1, &eth(0x0806, &req));
        assert!(p.info.contains("est à aa:bb:cc:dd:ee:ff"));
    }

    #[test]
    fn english_explanations_and_field_names() {
        use multitool_core::i18n::{with_lang, Lang};
        let ping = [8u8, 0, 0, 0, 0, 7, 0, 3];
        let frame = eth(0x0800, &ipv4(1, A, B, &ping));
        let p = with_lang(Lang::En, || dissect(1, &frame));
        assert_eq!(p.info, "Echo (ping): request id=7 seq=3");
        assert!(p.explain.contains("pings"), "{}", p.explain);
        let unreachable = [3u8, 3, 0, 0, 0, 0, 0, 0];
        let frame = eth(0x0800, &ipv4(1, B, A, &unreachable));
        let p = with_lang(Lang::En, || dissect(1, &frame));
        assert!(p.info.contains("port closed") && p.explain.contains("no program is listening"), "{p:?}");
        let ip = p.layers.iter().find(|l| l.name == "IPv4").expect("couche IPv4");
        assert!(ip.fields.iter().any(|(k, _)| k == "Time to live (TTL)"), "{:?}", ip.fields);
        assert!(with_lang(Lang::En, service_name_for_test).contains("web"));
    }

    fn service_name_for_test() -> String {
        super::super::model::service_name(80).unwrap_or("").to_string()
    }

    #[test]
    fn icmp_echo_and_unreachable() {
        let ping = [8u8, 0, 0, 0, 0, 7, 0, 3];
        let p = dissect(1, &eth(0x0800, &ipv4(1, A, B, &ping)));
        assert_eq!(p.info, "Echo (ping) : requête id=7 seq=3");
        assert!(p.explain.contains("envoie un ping"));
        let unreachable = [3u8, 3, 0, 0, 0, 0, 0, 0];
        let p = dissect(1, &eth(0x0800, &ipv4(1, B, A, &unreachable)));
        assert!(p.info.contains("port fermé") && p.explain.contains("aucun programme n'écoute"));
    }

    #[test]
    fn ipv6_and_other_link_types_are_understood() {
        let mut v6 = vec![0x60, 0, 0, 0, 0, 8, 17, 64];
        v6.extend([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        v6.extend([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        v6.extend(udp(1, 2, &[]));
        let p = dissect(1, &eth(0x86dd, &v6));
        assert_eq!((p.src.as_str(), p.proto.as_str()), ("fe80::1", "UDP"));
        // IP brut et boucle locale BSD (4 octets de famille)
        let raw = ipv4(17, A, B, &udp(1, 2, b"x"));
        assert_eq!(dissect(12, &raw).src, "192.168.1.10");
        let mut null = vec![2, 0, 0, 0];
        null.extend(&raw);
        assert_eq!(dissect(0, &null).dst, "93.184.216.34");
        // Linux « any » : 16 octets d'en-tête puis le type
        let mut sll = vec![0u8; 14];
        sll.extend([0x08, 0x00]);
        sll.extend(&raw);
        assert_eq!(dissect(113, &sll).proto, "UDP");
    }

    #[test]
    fn broken_packets_never_panic() {
        let full = eth(0x0800, &ipv4(6, A, B, &tcp(1, 2, 0x02, b"abc")));
        for cut in 0..full.len() {
            let p = dissect(1, &full[..cut]);
            assert!(!p.info.is_empty() || !p.proto.is_empty() || cut < 14, "cut={cut}");
        }
        assert!(dissect(1, &[]).info.contains("tronquée"));
        assert!(dissect(999, &[1, 2, 3]).info.contains("non pris en charge"));
        // en-tête IPv4 menteur : longueur totale > données, IHL invalide
        let mut lie = ipv4(17, A, B, &udp(1, 2, b"x"));
        lie[2] = 0xff;
        lie[3] = 0xff;
        let _ = dissect(12, &lie);
        lie[0] = 0x4f;
        let _ = dissect(12, &lie);
    }

    #[test]
    fn padding_after_the_ip_length_is_ignored() {
        let mut frame = eth(0x0800, &ipv4(17, A, B, &udp(1, 2, b"ab")));
        frame.extend([0u8; 20]);
        assert_eq!(dissect(1, &frame).payload_len, 2);
    }
}
