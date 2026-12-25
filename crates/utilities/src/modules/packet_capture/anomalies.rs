//! Détections simples sur les paquets conservés : balayage de ports ou de machines, adresse IP revendiquée par deux
//! adresses MAC (doublon ou usurpation ARP), identifiants envoyés en clair. Aucune accusation : chaque constat dit
//! aussi quelle explication innocente est possible.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};

use super::flow::{arp_packet, tcp_segment};
use super::model::mac_text;

use multitool_core::i18n::tr;
use multitool_core::tf;

/// Nombre de ports différents d'une même machine à partir duquel une série de demandes de connexion ressemble à un balayage.
pub const SCAN_PORTS: usize = 15;
/// Nombre de machines privées différentes visées sur un même port à partir duquel on parle de balayage du réseau.
pub const SWEEP_HOSTS: usize = 20;

/// Un constat : gravité, titre court et explication.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Anomaly {
    pub level: &'static str,
    pub title: String,
    pub detail: String,
}

/// Adresse réservée au réseau local (RFC 1918 pour IPv4, adresses locales pour IPv6).
fn is_private(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_private() || v4.is_link_local(),
        IpAddr::V6(v6) => (v6.segments()[0] & 0xfe00) == 0xfc00 || (v6.segments()[0] & 0xffc0) == 0xfe80,
    }
}

/// Liste courte de ports pour une phrase (« 22, 23, 80… »).
fn some_ports(ports: &BTreeSet<u16>) -> String {
    let shown: Vec<String> = ports.iter().take(10).map(u16::to_string).collect();
    format!("{}{}", shown.join(", "), if ports.len() > 10 { "…" } else { "" })
}

/// Cherche des comportements inhabituels dans des paquets bruts (`link` : type de liaison de la capture).
pub fn detect<'a>(link: i32, packets: impl Iterator<Item = &'a [u8]>) -> Vec<Anomaly> {
    let mut probes: BTreeMap<IpAddr, BTreeMap<IpAddr, BTreeSet<u16>>> = BTreeMap::new();
    let mut owners: BTreeMap<Ipv4Addr, BTreeSet<[u8; 6]>> = BTreeMap::new();
    let mut clear_logins: BTreeMap<(IpAddr, IpAddr, u16, &'static str), usize> = BTreeMap::new();
    for data in packets {
        if let Some(seg) = tcp_segment(link, data) {
            if seg.is_syn_only() {
                probes.entry(seg.src).or_default().entry(seg.dst).or_default().insert(seg.dport);
            } else if !seg.payload.is_empty() {
                if seg.dport == 21 && seg.payload.len() >= 5 && seg.payload[..5].eq_ignore_ascii_case(b"PASS ") {
                    *clear_logins.entry((seg.src, seg.dst, seg.dport, tr("FTP (commande PASS)", "FTP (PASS command)"))).or_default() += 1;
                } else if seg.payload.len() >= 14 && [&b"GET "[..], b"POST ", b"PUT "].iter().any(|verb| seg.payload.starts_with(verb)) {
                    let lower = seg.payload.to_ascii_lowercase();
                    if lower.windows(23).any(|w| w == b"\r\nauthorization: basic ") {
                        *clear_logins.entry((seg.src, seg.dst, seg.dport, tr("HTTP (en-tête Authorization: Basic)", "HTTP (Authorization: Basic header)"))).or_default() += 1;
                    }
                }
            }
        } else if let Some(arp) = arp_packet(link, data) {
            if !arp.sender_ip.is_unspecified() && arp.sender_mac != [0; 6] {
                owners.entry(arp.sender_ip).or_default().insert(arp.sender_mac);
            }
        }
    }

    let mut out = Vec::new();
    for (src, targets) in &probes {
        for (dst, ports) in targets {
            if ports.len() >= SCAN_PORTS {
                out.push(Anomaly {
                    level: "Élevé",
                    title: tf!("Balayage de ports : {src} → {dst}", "Port sweep: {src} → {dst}"),
                    detail: tf!(
                        "{src} a demandé à ouvrir une connexion sur {} ports différents de {dst} ({}). C'est ce que fait un scanner (Nmap…). Si c'est vous ou votre outil de supervision, c'est normal.", "{src} asked to open a connection on {} different ports of {dst} ({}). This is what a scanner (Nmap…) does. If it is you or your monitoring tool, it is normal.",
                        ports.len(),
                        some_ports(ports)
                    ),
                });
            }
        }
        let mut by_port: BTreeMap<u16, BTreeSet<&IpAddr>> = BTreeMap::new();
        for (dst, ports) in targets {
            if is_private(dst) {
                for port in ports {
                    by_port.entry(*port).or_default().insert(dst);
                }
            }
        }
        for (port, hosts) in by_port {
            if hosts.len() >= SWEEP_HOSTS {
                out.push(Anomaly {
                    level: "Moyen",
                    title: tf!("Balayage du réseau : {src}, port {port}", "Network sweep: {src}, port {port}"),
                    detail: tf!(
                        "{src} a sondé le port {port} de {} machines du réseau local. C'est la façon de chercher les machines d'un service (découverte, ver, scanner). Une application de découverte réseau légitime fait la même chose.", "{src} probed port {port} of {} machines on the local network. This is how machines offering a service are searched for (discovery, worm, scanner). A legitimate network discovery application does the same.",
                        hosts.len()
                    ),
                });
            }
        }
    }
    for (ip, macs) in owners {
        if macs.len() >= 2 {
            out.push(Anomaly {
                level: "Élevé",
                title: tf!("Adresse {ip} annoncée par {} adresses MAC", "Address {ip} announced by {} MAC addresses", macs.len()),
                detail: tf!(
                    "Cartes ARP vues pour {ip} : {}. Deux machines se disputent la même adresse : doublon d'adresse IP, passerelle redondante (VRRP/HSRP), carte réseau double, ou usurpation ARP qui détourne le trafic. Comparez avec la vraie adresse MAC de cette machine.", "ARP cards seen for {ip}: {}. Two machines are fighting over the same address: duplicate IP address, redundant gateway (VRRP/HSRP), dual network card, or ARP spoofing that diverts traffic. Compare with the real MAC address of this machine.",
                    macs.iter().map(|m| mac_text(m)).collect::<Vec<_>>().join(", ")
                ),
            });
        }
    }
    for ((src, dst, port, how), count) in clear_logins {
        out.push(Anomaly {
            level: "Élevé",
            title: tf!("Identifiants en clair : {src} → {dst}:{port}", "Clear-text credentials: {src} → {dst}:{port}"),
            detail: tf!(
                "{count} envoi(s) d'identifiants non chiffrés vers {dst} ({how}). N'importe qui sur le chemin peut les lire : préférez la version chiffrée du service (SFTP/FTPS, HTTPS). Le contenu n'est pas affiché ici.", "{count} unencrypted credential submission(s) to {dst} ({how}). Anyone on the path can read them: prefer the encrypted version of the service (SFTP/FTPS, HTTPS). The content is not shown here."
            ),
        });
    }
    out.sort_by_key(|a| (a.level != "Élevé", a.level != "Moyen"));
    out
}

#[cfg(test)]
mod tests {
    use super::super::dissect::tests::{eth, ipv4, A, B};
    use super::*;

    fn tcp_syn(sport: u16, dport: u16, flags: u8, payload: &[u8]) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend(sport.to_be_bytes());
        v.extend(dport.to_be_bytes());
        v.extend(1u32.to_be_bytes());
        v.extend(0u32.to_be_bytes());
        v.extend([0x50, flags]);
        v.extend(64240u16.to_be_bytes());
        v.extend([0, 0, 0, 0]);
        v.extend(payload);
        v
    }

    fn tcp_frame(src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16, flags: u8, payload: &[u8]) -> Vec<u8> {
        eth(0x0800, &ipv4(6, src, dst, &tcp_syn(sport, dport, flags, payload)))
    }

    fn arp_frame(mac: [u8; 6], ip: [u8; 4]) -> Vec<u8> {
        let mut body = vec![0, 1, 8, 0, 6, 4, 0, 2];
        body.extend(mac);
        body.extend(ip);
        body.extend([0; 6]);
        body.extend([192, 168, 1, 99]);
        eth(0x0806, &body)
    }

    fn run(frames: &[Vec<u8>]) -> Vec<Anomaly> {
        detect(1, frames.iter().map(Vec::as_slice))
    }

    #[test]
    fn normal_browsing_raises_nothing() {
        let mut frames = Vec::new();
        for port in [80u16, 443, 443, 8080] {
            frames.push(tcp_frame(A, B, 50000 + port, port, 0x02, b""));
            frames.push(tcp_frame(B, A, port, 50000 + port, 0x12, b""));
        }
        frames.push(arp_frame([1, 2, 3, 4, 5, 6], [192, 168, 1, 1]));
        frames.push(arp_frame([1, 2, 3, 4, 5, 6], [192, 168, 1, 1]));
        frames.push(tcp_frame(A, B, 50001, 80, 0x18, b"GET / HTTP/1.1\r\nHost: a\r\n\r\n"));
        assert_eq!(run(&frames), vec![]);
    }

    #[test]
    fn a_port_scan_is_reported_only_from_the_threshold() {
        let below: Vec<Vec<u8>> = (1..SCAN_PORTS as u16).map(|p| tcp_frame(A, B, 40000, p, 0x02, b"")).collect();
        assert_eq!(run(&below), vec![]);
        let at: Vec<Vec<u8>> = (1..=SCAN_PORTS as u16).map(|p| tcp_frame(A, B, 40000, p, 0x02, b"")).collect();
        let found = run(&at);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].level, "Élevé");
        assert_eq!(found[0].title, "Balayage de ports : 192.168.1.10 → 93.184.216.34");
        assert!(found[0].detail.contains("15 ports différents") && found[0].detail.contains("1, 2, 3, 4, 5, 6, 7, 8, 9, 10…"), "{}", found[0].detail);
        // Des SYN+ACK (réponses) ne comptent pas.
        let replies: Vec<Vec<u8>> = (1..=40u16).map(|p| tcp_frame(B, A, p, 40000, 0x12, b"")).collect();
        assert_eq!(run(&replies), vec![]);
    }

    #[test]
    fn a_sweep_of_private_machines_is_reported_but_not_public_browsing() {
        let sweep: Vec<Vec<u8>> = (1..=SWEEP_HOSTS as u8).map(|h| tcp_frame(A, [192, 168, 1, 100 + h], 40000, 445, 0x02, b"")).collect();
        let found = run(&sweep);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].level, "Moyen");
        assert!(found[0].title.contains("port 445") && found[0].detail.contains("20 machines"), "{found:?}");
        let public: Vec<Vec<u8>> = (1..=40u8).map(|h| tcp_frame(A, [93, 184, 216, h], 40000, 443, 0x02, b"")).collect();
        assert_eq!(run(&public), vec![], "beaucoup de sites publics en HTTPS, c'est la navigation");
    }

    #[test]
    fn two_macs_for_one_ip_are_reported_but_probes_are_ignored() {
        let frames = vec![
            arp_frame([1, 1, 1, 1, 1, 1], [192, 168, 1, 1]),
            arp_frame([2, 2, 2, 2, 2, 2], [192, 168, 1, 1]),
            arp_frame([3, 3, 3, 3, 3, 3], [0, 0, 0, 0]),
            arp_frame([4, 4, 4, 4, 4, 4], [0, 0, 0, 0]),
        ];
        let found = run(&frames);
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].title, "Adresse 192.168.1.1 annoncée par 2 adresses MAC");
        assert!(found[0].detail.contains("01:01:01:01:01:01, 02:02:02:02:02:02") && found[0].detail.contains("usurpation ARP"));
    }

    #[test]
    fn clear_text_credentials_are_flagged_without_showing_them() {
        let ftp = tcp_frame(A, B, 50000, 21, 0x18, b"PASS secret123\r\n");
        let http = tcp_frame(A, B, 50001, 8080, 0x18, b"GET /admin HTTP/1.1\r\nHost: x\r\nAuthorization: Basic dXNlcjpwdw==\r\n\r\n");
        let harmless = tcp_frame(A, B, 50002, 80, 0x18, b"GET / HTTP/1.1\r\nHost: x\r\n\r\n");
        let found = run(&[ftp, http, harmless]);
        assert_eq!(found.len(), 2);
        assert!(found.iter().all(|a| a.level == "Élevé" && a.title.starts_with("Identifiants en clair")));
        assert!(found.iter().any(|a| a.detail.contains("FTP")) && found.iter().any(|a| a.detail.contains("Authorization: Basic")));
        let all = format!("{found:?}");
        assert!(!all.contains("secret123") && !all.contains("dXNlcjpwdw"), "le secret ne doit jamais apparaître");
    }

    #[test]
    fn findings_are_sorted_by_severity() {
        let mut frames: Vec<Vec<u8>> = (1..=SWEEP_HOSTS as u8).map(|h| tcp_frame(A, [192, 168, 1, 100 + h], 40000, 445, 0x02, b"")).collect();
        frames.push(arp_frame([1, 1, 1, 1, 1, 1], [192, 168, 1, 1]));
        frames.push(arp_frame([2, 2, 2, 2, 2, 2], [192, 168, 1, 1]));
        let levels: Vec<&str> = run(&frames).iter().map(|a| a.level).collect();
        assert_eq!(levels, vec!["Élevé", "Moyen"]);
    }
}
