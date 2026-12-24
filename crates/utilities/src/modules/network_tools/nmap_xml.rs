//! Résultat d'un scan de ports au format XML de Nmap (`nmaprun`), que lisent de nombreux outils
//! (Zenmap, Metasploit, Nessus, Faraday, scripts d'inventaire…).
//!
//! Le fichier décrit un hôte, les ports ouverts avec leur service, et résume les autres ports
//! (fermés ou sans réponse). Il porte `scanner="multitool"` : il n'a pas été produit par Nmap.

use std::net::IpAddr;

use jiff::tz::TimeZone;
use jiff::Timestamp;

use super::services::service_name;
use super::versions::{parse_banner, Product};

/// Ce qu'a donné le scan, tel que le format Nmap le décrit.
pub struct Scan<'a> {
    /// Machine scannée.
    pub address: IpAddr,
    /// Nom saisi par l'utilisateur, s'il ne s'agissait pas d'une adresse.
    pub hostname: Option<&'a str>,
    /// Ports demandés, sous la forme saisie (`1-1024`).
    pub spec: &'a str,
    /// Nombre de ports testés.
    pub tested: usize,
    /// Ports ouverts avec leur bannière brute (éventuellement vide), triés.
    pub open: &'a [(u16, String)],
    pub closed: usize,
    pub filtered: usize,
    /// Début du scan (secondes depuis 1970) et durée.
    pub started: i64,
    pub elapsed_secs: f64,
    /// Version de Multitool, écrite dans l'en-tête.
    pub version: &'a str,
}

/// Échappe un texte pour un attribut ou un contenu XML, et retire les caractères que XML 1.0 interdit.
fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            '\t' | '\n' | '\r' => out.push(' '),
            c if (c as u32) < 0x20 || c == '\u{fffe}' || c == '\u{ffff}' => {}
            c => out.push(c),
        }
    }
    out
}

/// Date à la manière de Nmap (« Wed Dec 24 21:45:29 2026 »), dans le fuseau donné.
fn stamp(seconds: i64, zone: &TimeZone) -> String {
    Timestamp::from_second(seconds)
        .map(|t| t.to_zoned(zone.clone()).strftime("%a %b %e %H:%M:%S %Y").to_string())
        .unwrap_or_default()
}

/// Élément `<service>` d'un port ouvert.
fn service_element(port: u16, banner: &str) -> String {
    let product: Option<Product> = parse_banner(banner);
    let table_name = service_name(port).to_lowercase();
    match product {
        Some(p) => {
            let name = match p.name.as_str() {
                "OpenSSH" | "Dropbear" => "ssh".to_string(),
                "Apache httpd" | "nginx" | "Microsoft IIS" => "http".to_string(),
                "vsftpd" | "ProFTPD" | "Pure-FTPd" => "ftp".to_string(),
                _ if !table_name.is_empty() => table_name,
                _ => "unknown".to_string(),
            };
            let extra = if p.extra.is_empty() { String::new() } else { format!(" extrainfo=\"{}\"", escape(&p.extra)) };
            format!(
                "<service name=\"{}\" product=\"{}\" version=\"{}\"{} method=\"probed\" conf=\"10\"/>",
                escape(&name),
                escape(&p.name),
                escape(&p.version),
                extra
            )
        }
        None if !table_name.is_empty() => format!("<service name=\"{}\" method=\"table\" conf=\"3\"/>", escape(&table_name)),
        None => String::new(),
    }
}

/// Document XML complet. `zone` sert aux dates lisibles (`startstr`, `timestr`) ; les dates numériques sont en secondes Unix.
pub fn render(scan: &Scan, zone: &TimeZone) -> String {
    let family = if scan.address.is_ipv4() { "ipv4" } else { "ipv6" };
    let ended = scan.started + scan.elapsed_secs.round() as i64;
    let summary = format!("Multitool done at {}; 1 IP address (1 host up) scanned in {:.2} seconds", stamp(ended, zone), scan.elapsed_secs);
    let mut xml = String::new();
    xml.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE nmaprun>\n");
    xml.push_str(&format!(
        "<nmaprun scanner=\"multitool\" args=\"multitool port_scanner {} {}\" start=\"{}\" startstr=\"{}\" version=\"{}\" xmloutputversion=\"1.05\">\n",
        escape(&scan.address.to_string()),
        escape(scan.spec),
        scan.started,
        escape(&stamp(scan.started, zone)),
        escape(scan.version)
    ));
    xml.push_str(&format!("<scaninfo type=\"connect\" protocol=\"tcp\" numservices=\"{}\" services=\"{}\"/>\n", scan.tested, escape(scan.spec)));
    xml.push_str("<verbose level=\"0\"/>\n<debugging level=\"0\"/>\n");
    xml.push_str(&format!("<host starttime=\"{}\" endtime=\"{}\">\n", scan.started, ended));
    xml.push_str("<status state=\"up\" reason=\"syn-ack\" reason_ttl=\"0\"/>\n");
    xml.push_str(&format!("<address addr=\"{}\" addrtype=\"{family}\"/>\n", escape(&scan.address.to_string())));
    match scan.hostname {
        Some(name) => xml.push_str(&format!("<hostnames>\n<hostname name=\"{}\" type=\"user\"/>\n</hostnames>\n", escape(name))),
        None => xml.push_str("<hostnames>\n</hostnames>\n"),
    }
    xml.push_str("<ports>\n");
    if scan.closed > 0 {
        xml.push_str(&format!(
            "<extraports state=\"closed\" count=\"{0}\">\n<extrareasons reason=\"conn-refused\" count=\"{0}\"/>\n</extraports>\n",
            scan.closed
        ));
    }
    if scan.filtered > 0 {
        xml.push_str(&format!(
            "<extraports state=\"filtered\" count=\"{0}\">\n<extrareasons reason=\"no-responses\" count=\"{0}\"/>\n</extraports>\n",
            scan.filtered
        ));
    }
    for (port, banner) in scan.open {
        xml.push_str(&format!("<port protocol=\"tcp\" portid=\"{port}\"><state state=\"open\" reason=\"syn-ack\" reason_ttl=\"0\"/>"));
        xml.push_str(&service_element(*port, banner));
        if !banner.trim().is_empty() {
            xml.push_str(&format!("<script id=\"banner\" output=\"{}\"/>", escape(banner.trim())));
        }
        xml.push_str("</port>\n");
    }
    xml.push_str("</ports>\n");
    xml.push_str("<times srtt=\"0\" rttvar=\"0\" to=\"100000\"/>\n</host>\n");
    xml.push_str(&format!(
        "<runstats>\n<finished time=\"{}\" timestr=\"{}\" elapsed=\"{:.2}\" summary=\"{}\" exit=\"success\"/>\n<hosts up=\"1\" down=\"0\" total=\"1\"/>\n</runstats>\n</nmaprun>\n",
        ended,
        escape(&stamp(ended, zone)),
        scan.elapsed_secs,
        escape(&summary)
    ));
    xml
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scan<'a>(open: &'a [(u16, String)]) -> Scan<'a> {
        Scan {
            address: "192.168.1.10".parse().unwrap(),
            hostname: Some("nas.local"),
            spec: "1-1024",
            tested: 1024,
            open,
            closed: 1020,
            filtered: 2,
            started: 1_798_148_729, // 2026-12-24 21:45:29 UTC
            elapsed_secs: 4.236,
            version: "0.46.0",
        }
    }

    #[test]
    fn the_document_has_the_nmap_structure() {
        let open = vec![(22u16, "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3".to_string()), (80, "Server: nginx/1.18.0".to_string()), (9999, String::new())];
        let xml = render(&scan(&open), &TimeZone::UTC);
        assert!(xml.starts_with("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE nmaprun>\n<nmaprun scanner=\"multitool\""));
        assert!(xml.contains("xmloutputversion=\"1.05\""));
        assert!(xml.contains("<scaninfo type=\"connect\" protocol=\"tcp\" numservices=\"1024\" services=\"1-1024\"/>"));
        assert!(xml.contains("<address addr=\"192.168.1.10\" addrtype=\"ipv4\"/>"));
        assert!(xml.contains("<hostname name=\"nas.local\" type=\"user\"/>"));
        assert!(xml.contains("<extraports state=\"closed\" count=\"1020\">"));
        assert!(xml.contains("<extraports state=\"filtered\" count=\"2\">"));
        assert!(xml.contains("<hosts up=\"1\" down=\"0\" total=\"1\"/>"));
        assert!(xml.trim_end().ends_with("</nmaprun>"));
    }

    #[test]
    fn open_ports_carry_service_product_and_version() {
        let open = vec![(22u16, "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3".to_string()), (80, "Server: nginx/1.18.0".to_string()), (9999, String::new())];
        let xml = render(&scan(&open), &TimeZone::UTC);
        assert!(xml.contains("<port protocol=\"tcp\" portid=\"22\"><state state=\"open\" reason=\"syn-ack\" reason_ttl=\"0\"/><service name=\"ssh\" product=\"OpenSSH\" version=\"8.9p1\""));
        assert!(xml.contains("extrainfo=\"Ubuntu-3; protocole 2.0\""));
        assert!(xml.contains("<service name=\"http\" product=\"nginx\" version=\"1.18.0\""));
        assert!(xml.contains("<script id=\"banner\" output=\"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3\"/>"));
        // Port inconnu et sans bannière : ni service ni script.
        assert!(xml.contains("<port protocol=\"tcp\" portid=\"9999\"><state state=\"open\" reason=\"syn-ack\" reason_ttl=\"0\"/></port>"));
    }

    #[test]
    fn a_known_port_without_banner_uses_the_table() {
        let open = vec![(443u16, String::new())];
        let xml = render(&scan(&open), &TimeZone::UTC);
        assert!(xml.contains("<service name=\"https\" method=\"table\" conf=\"3\"/>"));
    }

    #[test]
    fn dates_follow_the_nmap_style() {
        let xml = render(&scan(&[]), &TimeZone::UTC);
        assert!(xml.contains("start=\"1798148729\" startstr=\"Thu Dec 24 21:45:29 2026\""), "{xml}");
        assert!(xml.contains("elapsed=\"4.24\""));
        assert!(xml.contains("<finished time=\"1798148733\""));
    }

    #[test]
    fn texts_are_escaped_and_forbidden_characters_removed() {
        let open = vec![(21u16, "220 ProFTPD 1.3.5 <\"ftp\"> & \u{1}co\u{7}de".to_string())];
        let mut data = scan(&open);
        data.hostname = Some("a&b\"<c>");
        let xml = render(&data, &TimeZone::UTC);
        assert!(xml.contains("name=\"a&amp;b&quot;&lt;c&gt;\""));
        assert!(xml.contains("&lt;&quot;ftp&quot;&gt; &amp; code"), "{xml}");
        assert!(!xml.contains('\u{1}') && !xml.contains('\u{7}'));
        // Le document reste du XML bien formé.
        let mut reader = quick_xml::Reader::from_str(&xml);
        loop {
            match reader.read_event() {
                Ok(quick_xml::events::Event::Eof) => break,
                Ok(_) => {}
                Err(e) => panic!("XML mal formé : {e}\n{xml}"),
            }
        }
    }

    #[test]
    fn an_ipv6_address_and_an_address_without_name_are_described() {
        let mut data = scan(&[]);
        data.address = "::1".parse().unwrap();
        data.hostname = None;
        data.closed = 0;
        data.filtered = 0;
        let xml = render(&data, &TimeZone::UTC);
        assert!(xml.contains("<address addr=\"::1\" addrtype=\"ipv6\"/>"));
        assert!(xml.contains("<hostnames>\n</hostnames>"));
        assert!(!xml.contains("<extraports"));
    }
}
