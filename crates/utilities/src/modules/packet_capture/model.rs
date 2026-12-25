//! Ce que le décodage d'un paquet produit : couches détaillées, résumé d'une ligne, explication en clair.

use std::net::IpAddr;

use multitool_core::i18n::tr;

/// Une couche du protocole (Ethernet, IPv4, TCP, DNS…) avec ses champs décodés.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Layer {
    pub name: String,
    pub fields: Vec<(String, String)>,
}

impl Layer {
    pub fn new(name: &str) -> Self {
        Self { name: name.into(), fields: Vec::new() }
    }

    /// Ajoute une ligne « libellé : valeur » à la couche.
    pub fn add(&mut self, label: &str, value: impl Into<String>) -> &mut Self {
        self.fields.push((label.into(), value.into()));
        self
    }
}

/// Faits retenus pour filtrer et compter sans refaire le décodage.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Facts {
    /// Protocoles présents, du plus bas au plus haut (`eth`, `ip`, `tcp`, `dns`…).
    pub protos: Vec<&'static str>,
    pub ip_src: Option<IpAddr>,
    pub ip_dst: Option<IpAddr>,
    pub sport: Option<u16>,
    pub dport: Option<u16>,
    pub mac_src: Option<[u8; 6]>,
    pub mac_dst: Option<[u8; 6]>,
    /// Noms rencontrés : DNS, nom de site HTTP, SNI TLS.
    pub names: Vec<String>,
    /// `tcp` ou `udp` quand il y a des ports.
    pub transport: Option<&'static str>,
}

impl Facts {
    /// Vrai si le paquet relève de ce protocole (sans tenir compte de la casse).
    pub fn has(&self, proto: &str) -> bool {
        self.protos.iter().any(|p| p.eq_ignore_ascii_case(proto))
    }
}

/// Ce qui reste en mémoire pour chaque paquet (le détail se recalcule à la demande).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Summary {
    pub src: String,
    pub dst: String,
    pub proto: String,
    pub info: String,
    pub facts: Facts,
    /// Longueur sur le câble.
    pub len: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Dissected {
    pub layers: Vec<Layer>,
    pub src: String,
    pub dst: String,
    /// Protocole le plus haut reconnu (`TCP`, `DNS`, `TLS`…).
    pub proto: String,
    pub info: String,
    /// Phrase en français qui dit ce que fait ce paquet.
    pub explain: String,
    pub facts: Facts,
    /// Contenu lisible de la charge utile (HTTP, texte…), si elle est du texte.
    pub text: Option<String>,
    /// Longueur de la charge utile applicative.
    pub payload_len: usize,
}

/// Adresse MAC au format `aa:bb:cc:dd:ee:ff`.
pub fn mac_text(m: &[u8]) -> String {
    m.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(":")
}

/// Vue hexadécimale : 16 octets par ligne, déport, hexa, ASCII.
pub fn hex_dump(data: &[u8]) -> String {
    let mut out = String::new();
    for (i, chunk) in data.chunks(16).enumerate() {
        let hex: Vec<String> = chunk.iter().map(|b| format!("{b:02x}")).collect();
        let ascii: String = chunk
            .iter()
            .map(|b| if (0x20..0x7f).contains(b) { *b as char } else { '.' })
            .collect();
        out.push_str(&format!("{:04x}  {:<47}  {}\n", i * 16, hex.join(" "), ascii));
    }
    out.trim_end().to_string()
}

/// Nom usuel d'un port bien connu.
pub fn service_name(port: u16) -> Option<&'static str> {
    Some(match port {
        20 | 21 => "FTP",
        22 => "SSH",
        23 => "Telnet",
        25 | 587 => tr("SMTP (courrier)", "SMTP (mail)"),
        53 => "DNS",
        67 | 68 => "DHCP",
        80 | 8080 => tr("HTTP (web)", "HTTP (web)"),
        110 => tr("POP3 (courrier)", "POP3 (mail)"),
        123 => tr("NTP (heure)", "NTP (time)"),
        135 => tr("RPC Windows", "Windows RPC"),
        137..=139 => "NetBIOS",
        143 => tr("IMAP (courrier)", "IMAP (mail)"),
        161 | 162 => "SNMP",
        389 => "LDAP",
        443 | 8443 => tr("HTTPS (web chiffré)", "HTTPS (encrypted web)"),
        445 => tr("SMB (partage Windows)", "SMB (Windows sharing)"),
        465 | 993 | 995 => tr("courrier chiffré", "encrypted mail"),
        514 => "syslog",
        636 => "LDAPS",
        1433 => "SQL Server",
        1900 => tr("SSDP (découverte UPnP)", "SSDP (UPnP discovery)"),
        3306 => "MySQL",
        3389 => tr("Bureau à distance (RDP)", "Remote Desktop (RDP)"),
        5353 => "mDNS",
        5355 => "LLMNR",
        5432 => "PostgreSQL",
        5900 => "VNC",
        6379 => "Redis",
        27017 => "MongoDB",
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_dump_shows_offsets_bytes_and_ascii() {
        let dump = hex_dump(b"GET / HTTP/1.1\r\nHost");
        let lines: Vec<&str> = dump.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].starts_with("0000  47 45 54 20 2f"));
        assert!(lines[0].ends_with("GET / HTTP/1.1.."));
        assert!(lines[1].starts_with("0010  48 6f 73 74"));
    }

    #[test]
    fn well_known_ports_have_names() {
        assert_eq!(service_name(53), Some("DNS"));
        assert_eq!(service_name(44444), None);
    }
}
