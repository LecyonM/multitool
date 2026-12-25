//! Lecture légère des paquets bruts (sans produire de texte) pour suivre un flux TCP et pour les détections d'anomalies :
//! segments TCP, messages ARP, remontage de la conversation dans chaque sens.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::dissect::{be16, be32, link_layer};
use super::model::Dissected;

use multitool_core::tf;

/// Octets conservés au plus par sens lors du remontage d'un flux.
pub const MAX_STREAM: usize = 256 * 1024;

/// Un segment TCP lu dans un paquet (la charge utile est empruntée au paquet).
#[derive(Debug)]
pub struct Segment<'a> {
    pub src: IpAddr,
    pub dst: IpAddr,
    pub sport: u16,
    pub dport: u16,
    pub seq: u32,
    pub flags: u8,
    pub payload: &'a [u8],
}

impl Segment<'_> {
    const SYN: u8 = 0x02;
    const ACK: u8 = 0x10;

    /// Demande d'ouverture : SYN sans ACK.
    pub fn is_syn_only(&self) -> bool {
        self.flags & Self::SYN != 0 && self.flags & Self::ACK == 0
    }

    /// Les deux extrémités, rangées dans un ordre fixe : la même clé pour les deux sens d'une conversation.
    pub fn key(&self) -> ((IpAddr, u16), (IpAddr, u16)) {
        let a = (self.src, self.sport);
        let b = (self.dst, self.dport);
        if a <= b {
            (a, b)
        } else {
            (b, a)
        }
    }
}

/// Un message ARP : l'émetteur annonce « cette adresse IP est à cette adresse MAC ».
#[derive(Debug, PartialEq, Eq)]
pub struct Arp {
    pub op: u16,
    pub sender_mac: [u8; 6],
    pub sender_ip: Ipv4Addr,
}

/// Adresses, protocole, charge utile et longueur totale (en-têtes IP compris, sans le bourrage de la trame) de la couche IP
/// d'un paquet (IPv4 ou IPv6) ; `None` pour un fragment ou une trame inconnue.
fn ip_payload(link: i32, data: &[u8]) -> Option<(IpAddr, IpAddr, u8, &[u8], usize)> {
    let (ethertype, offset) = link_layer(&mut Dissected::default(), link, data)?;
    let b = data.get(offset..)?;
    match ethertype {
        0x0800 => {
            if b.len() < 20 || b[0] >> 4 != 4 {
                return None;
            }
            let ihl = usize::from(b[0] & 0x0f) * 4;
            let total = usize::from(be16(b, 2)?);
            let end = if total >= ihl && total <= b.len() { total } else { b.len() };
            let fragment = (u16::from(b[6] & 0x1f) << 8) | u16::from(b[7]);
            if ihl < 20 || fragment != 0 {
                return None;
            }
            let src = Ipv4Addr::new(b[12], b[13], b[14], b[15]);
            let dst = Ipv4Addr::new(b[16], b[17], b[18], b[19]);
            Some((src.into(), dst.into(), b[9], b.get(ihl..end)?, end))
        }
        0x86dd => {
            if b.len() < 40 || b[0] >> 4 != 6 {
                return None;
            }
            let addr = |o: usize| {
                let mut a = [0u8; 16];
                a.copy_from_slice(&b[o..o + 16]);
                Ipv6Addr::from(a)
            };
            let payload_len = usize::from(be16(b, 4)?);
            let mut next = b[6];
            let mut at = 40;
            while matches!(next, 0 | 43 | 60) && at + 8 <= b.len() {
                let length = (usize::from(b[at + 1]) + 1) * 8;
                next = b[at];
                at += length;
            }
            let end = if payload_len > 0 && 40 + payload_len <= b.len() { 40 + payload_len } else { b.len() };
            Some((addr(8).into(), addr(24).into(), next, b.get(at..end)?, end))
        }
        _ => None,
    }
}

/// Segment TCP d'un paquet brut, ou `None` si ce n'est pas du TCP lisible.
pub fn tcp_segment(link: i32, data: &[u8]) -> Option<Segment<'_>> {
    let (src, dst, proto, b, _) = ip_payload(link, data)?;
    if proto != 6 || b.len() < 20 {
        return None;
    }
    let header = usize::from(b[12] >> 4) * 4;
    if header < 20 || header > b.len() {
        return None;
    }
    Some(Segment { src, dst, sport: be16(b, 0)?, dport: be16(b, 2)?, seq: be32(b, 4)?, flags: b[13], payload: &b[header..] })
}

/// Un paquet IP réduit à ce qu'il faut pour compter les octets par connexion (outil « Bande passante par application »).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Datagram {
    pub src: IpAddr,
    pub dst: IpAddr,
    /// Numéro de protocole IP : 6 = TCP, 17 = UDP, 1 / 58 = ICMP…
    pub proto: u8,
    /// Ports (0 pour un protocole qui n'en a pas).
    pub sport: u16,
    pub dport: u16,
    /// Longueur de la couche IP : en-têtes IP compris, trame (Ethernet…) et bourrage exclus.
    pub ip_len: usize,
}

/// Lit un paquet brut IPv4 ou IPv6 (TCP, UDP ou autre protocole), ou `None` si ce n'est pas de l'IP lisible.
pub fn datagram(link: i32, data: &[u8]) -> Option<Datagram> {
    let (src, dst, proto, b, ip_len) = ip_payload(link, data)?;
    let (sport, dport) = if matches!(proto, 6 | 17) && b.len() >= 4 { (be16(b, 0)?, be16(b, 2)?) } else { (0, 0) };
    Some(Datagram { src, dst, proto, sport, dport, ip_len })
}

/// Message ARP d'un paquet brut (IPv4 sur Ethernet), ou `None`.
pub fn arp_packet(link: i32, data: &[u8]) -> Option<Arp> {
    let (ethertype, offset) = link_layer(&mut Dissected::default(), link, data)?;
    if ethertype != 0x0806 {
        return None;
    }
    let b = data.get(offset..)?;
    if b.len() < 28 || be16(b, 0)? != 1 || be16(b, 2)? != 0x0800 || b[4] != 6 || b[5] != 4 {
        return None;
    }
    let mut sender_mac = [0u8; 6];
    sender_mac.copy_from_slice(&b[8..14]);
    Some(Arp { op: be16(b, 6)?, sender_mac, sender_ip: Ipv4Addr::new(b[14], b[15], b[16], b[17]) })
}

/// Une conversation TCP remontée : ce que chaque côté a envoyé, dans l'ordre.
#[derive(Debug, PartialEq, Eq)]
pub struct Followed {
    pub client: (IpAddr, u16),
    pub server: (IpAddr, u16),
    /// Segments (paquets) de la conversation retrouvés dans la capture.
    pub packets: usize,
    pub to_server: Vec<u8>,
    pub to_client: Vec<u8>,
    /// Octets envoyés dans chaque sens, y compris ceux qui n'ont pas été gardés (au-delà de `MAX_STREAM`).
    pub to_server_total: usize,
    pub to_client_total: usize,
    /// Octets absents de la capture (paquets perdus ou hors mémoire), remplacés par un repère dans le texte.
    pub missing: usize,
}

/// Remonte la conversation à laquelle appartient `selected` à partir de tous les segments de la capture.
pub fn follow<'a>(selected: &Segment<'_>, all: impl Iterator<Item = Segment<'a>>) -> Followed {
    let key = selected.key();
    let segments: Vec<Segment<'a>> = all.filter(|s| s.key() == key).collect();
    let client = segments.iter().find(|s| s.is_syn_only()).map_or((selected.src, selected.sport), |s| (s.src, s.sport));
    let server = if key.0 == client { key.1 } else { key.0 };
    let (mut up, mut down): (Vec<&Segment>, Vec<&Segment>) = (Vec::new(), Vec::new());
    for s in &segments {
        if (s.src, s.sport) == client {
            up.push(s);
        } else {
            down.push(s);
        }
    }
    let (to_server, to_server_total, gaps_up) = reassemble(&up);
    let (to_client, to_client_total, gaps_down) = reassemble(&down);
    Followed { client, server, packets: segments.len(), to_server, to_client, to_server_total, to_client_total, missing: gaps_up + gaps_down }
}

/// Remet les segments d'un sens dans l'ordre des numéros de séquence : doublons (retransmissions) écartés, trous signalés.
/// Renvoie (octets gardés, octets au total, octets manquants).
fn reassemble(segments: &[&Segment<'_>]) -> (Vec<u8>, usize, usize) {
    let base = segments.iter().find(|s| s.flags & 0x02 != 0).map(|s| s.seq.wrapping_add(1)).or_else(|| segments.first().map(|s| s.seq));
    let Some(base) = base else { return (Vec::new(), 0, 0) };
    let mut ordered: Vec<(i64, &[u8])> = segments
        .iter()
        .filter(|s| !s.payload.is_empty())
        .map(|s| (i64::from(s.seq.wrapping_sub(base) as i32), s.payload))
        .collect();
    ordered.sort_by_key(|(at, _)| *at);
    let (mut out, mut next, mut total, mut missing) = (Vec::new(), 0i64, 0usize, 0usize);
    for (at, payload) in ordered {
        let end = at + payload.len() as i64;
        if end <= next {
            continue;
        }
        if at > next {
            let gap = (at - next) as usize;
            missing += gap;
            total += gap;
            if out.len() < MAX_STREAM {
                out.extend(tf!("\n[… {gap} octet(s) absent(s) de la capture …]\n", "\n[… {gap} byte(s) missing from the capture …]\n").into_bytes());
            }
            next = at;
        }
        let fresh = &payload[(next - at) as usize..];
        total += fresh.len();
        if out.len() < MAX_STREAM {
            let room = MAX_STREAM - out.len();
            out.extend_from_slice(&fresh[..fresh.len().min(room)]);
        }
        next = end;
    }
    (out, total, missing)
}

/// Texte affichable d'un flux : caractères de contrôle remplacés par « · », TLS reconnu et signalé, longueur bornée à `limit` caractères.
pub fn readable(bytes: &[u8], total: usize, limit: usize) -> String {
    if bytes.is_empty() {
        return "(rien)".into();
    }
    if bytes.len() > 2 && matches!(bytes[0], 0x16 | 0x17) && bytes[1] == 0x03 {
        return tf!("Contenu chiffré (TLS) : {total} octets illisibles sans la clé de la session.", "Encrypted content (TLS): {total} bytes unreadable without the session key.");
    }
    let text = String::from_utf8_lossy(bytes);
    let mut out = String::new();
    let mut shown = 0usize;
    let mut binary = 0usize;
    for c in text.chars() {
        if shown >= limit {
            break;
        }
        shown += 1;
        match c {
            '\r' => shown -= 1,
            '\n' | '\t' => out.push(c),
            c if c.is_control() || c == '\u{fffd}' => {
                binary += 1;
                out.push('·');
            }
            c => out.push(c),
        }
    }
    let mut head = String::new();
    if binary * 100 > shown * 30 {
        head = tf!("Contenu surtout binaire ({total} octets), aperçu :\n", "Mostly binary content ({total} bytes), preview:\n");
    }
    let cut = if text.chars().count() > limit || total > bytes.len() {
        tf!("\n… (suite non affichée : {total} octets au total)", "\n… (rest not shown: {total} bytes in total)")
    } else {
        String::new()
    };
    format!("{head}{out}{cut}")
}

#[cfg(test)]
mod tests {
    use super::super::dissect::tests::{eth, ipv4, A, B};
    use super::*;

    /// Segment TCP avec numéro de séquence choisi.
    fn tcp_seq(sport: u16, dport: u16, seq: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend(sport.to_be_bytes());
        v.extend(dport.to_be_bytes());
        v.extend(seq.to_be_bytes());
        v.extend(0u32.to_be_bytes());
        v.extend([0x50, flags]);
        v.extend(64240u16.to_be_bytes());
        v.extend([0, 0, 0, 0]);
        v.extend(payload);
        v
    }

    fn frame(from_client: bool, seq: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
        let (src, dst, sport, dport) = if from_client { (A, B, 50000, 80) } else { (B, A, 80, 50000) };
        eth(0x0800, &ipv4(6, src, dst, &tcp_seq(sport, dport, seq, flags, payload)))
    }

    fn follow_all(frames: &[Vec<u8>], pick: usize) -> Followed {
        let selected = tcp_segment(1, &frames[pick]).unwrap();
        follow(&selected, frames.iter().filter_map(|f| tcp_segment(1, f)))
    }

    #[test]
    fn a_segment_is_read_from_ipv4_and_ipv6() {
        let f = frame(true, 7, 0x18, b"hello");
        let s = tcp_segment(1, &f).unwrap();
        assert_eq!((s.sport, s.dport, s.seq, s.flags, s.payload), (50000, 80, 7, 0x18, &b"hello"[..]));
        assert_eq!(s.src, IpAddr::from(A));
        assert!(!s.is_syn_only() && tcp_segment(1, &frame(true, 1, 0x02, b"")).unwrap().is_syn_only());
        assert!(!tcp_segment(1, &frame(true, 1, 0x12, b"")).unwrap().is_syn_only(), "SYN+ACK n'est pas une demande");
        // IPv6 avec TCP
        let mut v6 = vec![0x60, 0, 0, 0];
        let seg = tcp_seq(1234, 22, 5, 0x02, b"");
        v6.extend((seg.len() as u16).to_be_bytes());
        v6.extend([6, 64]);
        v6.extend(Ipv6Addr::LOCALHOST.octets());
        v6.extend(Ipv6Addr::LOCALHOST.octets());
        v6.extend(&seg);
        let frame6 = eth(0x86dd, &v6);
        let s6 = tcp_segment(1, &frame6).unwrap();
        assert_eq!((s6.sport, s6.dport, s6.src), (1234, 22, IpAddr::V6(Ipv6Addr::LOCALHOST)));
        // Ni UDP, ni tronqué, ni ARP
        assert!(tcp_segment(1, &eth(0x0800, &ipv4(17, A, B, &[0; 12]))).is_none());
        assert!(tcp_segment(1, &f[..30]).is_none());
        assert!(tcp_segment(1, &[]).is_none());
        // L'ordre des extrémités ne change pas la clé.
        assert_eq!(tcp_segment(1, &frame(true, 1, 2, b"")).unwrap().key(), tcp_segment(1, &frame(false, 1, 2, b"")).unwrap().key());
    }

    #[test]
    fn an_arp_message_is_read() {
        let mut body = vec![0, 1, 8, 0, 6, 4, 0, 2];
        body.extend([0xde, 0xad, 0xbe, 0xef, 0, 1]);
        body.extend([192, 168, 1, 1]);
        body.extend([0; 6]);
        body.extend([192, 168, 1, 10]);
        let arp = arp_packet(1, &eth(0x0806, &body)).unwrap();
        assert_eq!(arp, Arp { op: 2, sender_mac: [0xde, 0xad, 0xbe, 0xef, 0, 1], sender_ip: Ipv4Addr::new(192, 168, 1, 1) });
        assert!(arp_packet(1, &eth(0x0806, &body[..20])).is_none(), "tronqué");
        assert!(arp_packet(1, &eth(0x0800, &body)).is_none(), "pas de l'ARP");
    }

    #[test]
    fn a_conversation_is_rebuilt_in_both_directions_in_order() {
        let frames = vec![
            frame(true, 1000, 0x02, b""),
            frame(false, 5000, 0x12, b""),
            frame(true, 1001, 0x18, b"GET / HTTP/1.1\r\n"),
            frame(true, 1017, 0x18, b"Host: a\r\n\r\n"),
            frame(false, 5001, 0x18, b"HTTP/1.1 200 OK\r\n\r\nhi"),
        ];
        let followed = follow_all(&frames, 3);
        assert_eq!(followed.client, (IpAddr::from(A), 50000));
        assert_eq!(followed.server, (IpAddr::from(B), 80));
        assert_eq!(followed.packets, 5);
        assert_eq!(followed.to_server, b"GET / HTTP/1.1\r\nHost: a\r\n\r\n");
        assert_eq!(followed.to_client, b"HTTP/1.1 200 OK\r\n\r\nhi");
        assert_eq!(followed.missing, 0);
        // Le même résultat quel que soit le paquet choisi, côté serveur compris.
        assert_eq!(follow_all(&frames, 4), followed);
    }

    #[test]
    fn retransmissions_overlaps_and_reordering_are_handled() {
        let frames = vec![
            frame(true, 1000, 0x02, b""),
            frame(true, 1001, 0x18, b"AAAA"),
            frame(true, 1009, 0x18, b"CCCC"),
            frame(true, 1005, 0x18, b"BBBB"),
            frame(true, 1001, 0x18, b"AAAA"),
            frame(true, 1003, 0x18, b"AABB"),
        ];
        let followed = follow_all(&frames, 1);
        assert_eq!(String::from_utf8_lossy(&followed.to_server), "AAAABBBBCCCC");
        assert_eq!(followed.to_server_total, 12);
        assert_eq!(followed.missing, 0);
    }

    #[test]
    fn a_gap_is_marked_and_a_capture_started_mid_connection_still_works() {
        // Pas de SYN : la base est le premier segment vu ; 6 octets n'ont pas été capturés.
        let frames = vec![frame(true, 900_000, 0x18, b"debut"), frame(true, 900_011, 0x18, b"fin")];
        let followed = follow_all(&frames, 0);
        let text = String::from_utf8_lossy(&followed.to_server).into_owned();
        assert!(text.starts_with("debut\n[… 6 octet(s) absent(s) de la capture …]\nfin"), "{text}");
        assert_eq!((followed.missing, followed.to_server_total), (6, 14));
        assert_eq!(followed.client, (IpAddr::from(A), 50000), "sans SYN : l'expéditeur du paquet choisi");
    }

    #[test]
    fn sequence_numbers_wrap_around_and_other_flows_are_ignored() {
        let frames = vec![
            frame(true, u32::MAX - 1, 0x18, b"ab"),
            frame(true, 0, 0x18, b"cd"),
            eth(0x0800, &ipv4(6, A, B, &tcp_seq(50001, 80, 0, 0x18, b"autre flux"))),
        ];
        let followed = follow_all(&frames, 0);
        assert_eq!(followed.to_server, b"abcd");
        assert_eq!(followed.packets, 2, "l'autre conversation est écartée");
    }

    #[test]
    fn a_long_stream_is_capped_but_counted() {
        let chunk = vec![b'x'; 1000];
        let frames: Vec<Vec<u8>> = (0..300u32).map(|i| frame(true, 1 + i * 1000, 0x18, &chunk)).collect();
        let followed = follow_all(&frames, 0);
        assert_eq!(followed.to_server.len(), MAX_STREAM);
        assert_eq!(followed.to_server_total, 300_000);
    }

    #[test]
    fn text_is_made_readable() {
        assert_eq!(readable(b"", 0, 100), "(rien)");
        assert_eq!(readable(b"GET / HTTP/1.1\r\nHost: a\r\n", 25, 100), "GET / HTTP/1.1\nHost: a\n");
        assert_eq!(readable("héé\u{1}x".as_bytes(), 6, 100), "héé·x");
        let tls = readable(&[0x16, 0x03, 0x01, 0, 5, 1, 2, 3], 8, 100);
        assert!(tls.contains("Contenu chiffré (TLS) : 8 octets"), "{tls}");
        let binary = readable(&[0, 1, 2, 3, 4, 5, b'a', 0, 1, 2], 10, 100);
        assert!(binary.starts_with("Contenu surtout binaire (10 octets), aperçu :\n"), "{binary}");
        let long = readable(&vec![b'y'; 500], 500, 100);
        assert!(long.starts_with(&"y".repeat(100)) && long.ends_with("(suite non affichée : 500 octets au total)"), "{long}");
        let capped = readable(b"abc", 9_000, 100);
        assert!(capped.contains("9000 octets au total"), "{capped}");
    }
}
