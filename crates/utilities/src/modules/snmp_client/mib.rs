//! Noms et lecture « humaine » des objets SNMP courants (MIB-II, interfaces, Host Resources, imprimantes) :
//! `1.3.6.1.2.1.1.5.0` devient `sysName.0`, une durée en centièmes de seconde devient « 3 j 4 h », un type d'interface devient son nom.

use super::ber::{Oid, Value};

use multitool_core::i18n::tr;
use multitool_core::tf;
use multitool_core::i18n::LocalDecimal;

/// Objets connus, du plus général au plus précis ; `name_of` garde le préfixe le plus long.
const NAMES: &[(&str, &str)] = &[
    ("mib-2", "1.3.6.1.2.1"),
    ("system", "1.3.6.1.2.1.1"),
    ("sysDescr", "1.3.6.1.2.1.1.1"),
    ("sysObjectID", "1.3.6.1.2.1.1.2"),
    ("sysUpTime", "1.3.6.1.2.1.1.3"),
    ("sysContact", "1.3.6.1.2.1.1.4"),
    ("sysName", "1.3.6.1.2.1.1.5"),
    ("sysLocation", "1.3.6.1.2.1.1.6"),
    ("sysServices", "1.3.6.1.2.1.1.7"),
    ("interfaces", "1.3.6.1.2.1.2"),
    ("ifNumber", "1.3.6.1.2.1.2.1"),
    ("ifTable", "1.3.6.1.2.1.2.2"),
    ("ifIndex", "1.3.6.1.2.1.2.2.1.1"),
    ("ifDescr", "1.3.6.1.2.1.2.2.1.2"),
    ("ifType", "1.3.6.1.2.1.2.2.1.3"),
    ("ifMtu", "1.3.6.1.2.1.2.2.1.4"),
    ("ifSpeed", "1.3.6.1.2.1.2.2.1.5"),
    ("ifPhysAddress", "1.3.6.1.2.1.2.2.1.6"),
    ("ifAdminStatus", "1.3.6.1.2.1.2.2.1.7"),
    ("ifOperStatus", "1.3.6.1.2.1.2.2.1.8"),
    ("ifLastChange", "1.3.6.1.2.1.2.2.1.9"),
    ("ifInOctets", "1.3.6.1.2.1.2.2.1.10"),
    ("ifInDiscards", "1.3.6.1.2.1.2.2.1.13"),
    ("ifInErrors", "1.3.6.1.2.1.2.2.1.14"),
    ("ifOutOctets", "1.3.6.1.2.1.2.2.1.16"),
    ("ifOutDiscards", "1.3.6.1.2.1.2.2.1.19"),
    ("ifOutErrors", "1.3.6.1.2.1.2.2.1.20"),
    ("ip", "1.3.6.1.2.1.4"),
    ("ipForwarding", "1.3.6.1.2.1.4.1"),
    ("ipAddrTable", "1.3.6.1.2.1.4.20"),
    ("tcp", "1.3.6.1.2.1.6"),
    ("udp", "1.3.6.1.2.1.7"),
    ("snmp", "1.3.6.1.2.1.11"),
    ("host", "1.3.6.1.2.1.25"),
    ("hrSystemUptime", "1.3.6.1.2.1.25.1.1"),
    ("hrMemorySize", "1.3.6.1.2.1.25.2.2"),
    ("hrStorageTable", "1.3.6.1.2.1.25.2.3"),
    ("hrDeviceDescr", "1.3.6.1.2.1.25.3.2.1.3"),
    ("hrProcessorLoad", "1.3.6.1.2.1.25.3.3.1.2"),
    ("printmib", "1.3.6.1.2.1.43"),
    ("prtGeneralSerialNumber", "1.3.6.1.2.1.43.5.1.1.17"),
    ("prtMarkerLifeCount", "1.3.6.1.2.1.43.10.2.1.4"),
    ("prtMarkerSuppliesTable", "1.3.6.1.2.1.43.11.1"),
    ("prtMarkerSuppliesClass", "1.3.6.1.2.1.43.11.1.1.4"),
    ("prtMarkerSuppliesDescription", "1.3.6.1.2.1.43.11.1.1.6"),
    ("prtMarkerSuppliesMaxCapacity", "1.3.6.1.2.1.43.11.1.1.8"),
    ("prtMarkerSuppliesLevel", "1.3.6.1.2.1.43.11.1.1.9"),
    ("ifMIB", "1.3.6.1.2.1.31"),
    ("ifXTable", "1.3.6.1.2.1.31.1.1"),
    ("ifName", "1.3.6.1.2.1.31.1.1.1.1"),
    ("ifHCInOctets", "1.3.6.1.2.1.31.1.1.1.6"),
    ("ifHCOutOctets", "1.3.6.1.2.1.31.1.1.1.10"),
    ("ifHighSpeed", "1.3.6.1.2.1.31.1.1.1.15"),
    ("ifAlias", "1.3.6.1.2.1.31.1.1.1.18"),
    ("entPhysicalDescr", "1.3.6.1.2.1.47.1.1.1.1.2"),
    ("entPhysicalSerialNum", "1.3.6.1.2.1.47.1.1.1.1.11"),
    ("entPhysicalModelName", "1.3.6.1.2.1.47.1.1.1.1.13"),
    ("enterprises", "1.3.6.1.4.1"),
];

/// Un objet connu par son nom (`sysName`, `ifTable`…).
pub fn lookup(name: &str) -> Option<Oid> {
    NAMES.iter().find(|(n, _)| n.eq_ignore_ascii_case(name)).and_then(|(_, o)| Oid::parse(o).ok())
}

/// Lit un OID numérique ou un nom connu, avec éventuellement un suffixe (`sysName.0`, `ifDescr.3`).
pub fn resolve(text: &str) -> Result<Oid, String> {
    let text = text.trim();
    if !text.starts_with(|c: char| c.is_ascii_alphabetic()) {
        return Oid::parse(text);
    }
    let (name, rest) = text.split_once('.').unwrap_or((text, ""));
    let base = lookup(name).ok_or_else(|| tf!("nom d'objet inconnu : « {name} » (saisissez un OID numérique, ex. 1.3.6.1.2.1.1.5.0, ou un nom comme sysName, ifTable, hrDeviceDescr)", "unknown object name: “{name}” (enter a numeric OID, e.g. 1.3.6.1.2.1.1.5.0, or a name such as sysName, ifTable, hrDeviceDescr)"))?;
    let mut arcs = base.0;
    for part in rest.split('.').filter(|p| !p.is_empty()) {
        arcs.push(part.parse::<u32>().map_err(|_| tf!("suffixe invalide : « {part} » dans « {text} »", "invalid suffix: “{part}” in “{text}”"))?);
    }
    Ok(Oid(arcs))
}

/// Nom lisible : `sysName.0`, `ifDescr.7`, ou l'OID tel quel s'il est inconnu.
pub fn name_of(oid: &Oid) -> String {
    let best = NAMES.iter().filter_map(|(name, text)| Oid::parse(text).ok().map(|o| (*name, o))).filter(|(_, o)| oid.starts_with(o)).max_by_key(|(_, o)| o.0.len());
    match best {
        Some((name, base)) => {
            let rest = oid.suffix_after(&base);
            if rest.is_empty() {
                name.to_string()
            } else {
                format!("{name}.{}", rest.iter().map(u32::to_string).collect::<Vec<_>>().join("."))
            }
        }
        None => oid.to_string(),
    }
}

/// Durée en centièmes de seconde : « 3 j 4 h 12 min », « 45 s ».
pub fn uptime(ticks: u64) -> String {
    let total = ticks / 100;
    let (days, hours, minutes, seconds) = (total / 86_400, total % 86_400 / 3600, total % 3600 / 60, total % 60);
    let mut parts = Vec::new();
    if days > 0 {
        parts.push(tf!("{days} j", "{days} d"));
    }
    if hours > 0 {
        parts.push(format!("{hours} h"));
    }
    if minutes > 0 && days == 0 {
        parts.push(format!("{minutes} min"));
    }
    if parts.is_empty() {
        parts.push(format!("{seconds} s"));
    }
    parts.join(" ")
}

/// Texte lisible, sinon octets en hexadécimal séparés par « : ».
pub fn text_or_hex(bytes: &[u8]) -> String {
    // Certains agents terminent leurs chaînes par un octet nul ; une valeur faite uniquement de zéros reste en hexadécimal.
    let end = bytes.iter().rposition(|b| *b != 0).map_or(bytes.len(), |last| last + 1);
    match std::str::from_utf8(&bytes[..end]) {
        Ok(text) if end > 0 && text.chars().all(|c| !c.is_control() || matches!(c, '\n' | '\t' | '\r')) => text.split_whitespace().collect::<Vec<_>>().join(" "),
        _ => bytes.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(":"),
    }
}

/// Adresse MAC (6 octets) ; vide pour une interface sans adresse.
pub fn mac(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return String::new();
    }
    bytes.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(":")
}

/// Débit en bits par seconde : « 1 Gb/s », « 100 Mb/s ».
pub fn speed(bits_per_second: u64) -> String {
    match bits_per_second {
        0 => "—".into(),
        b if b >= 1_000_000_000 && b % 100_000_000 == 0 => format!("{} Gb/s", trim_decimal(b as f64 / 1e9)),
        b if b >= 1_000_000 => format!("{} Mb/s", trim_decimal(b as f64 / 1e6)),
        b if b >= 1000 => format!("{} kb/s", trim_decimal(b as f64 / 1e3)),
        b => format!("{b} b/s"),
    }
}

fn trim_decimal(value: f64) -> String {
    let text = format!("{value:.1}");
    text.strip_suffix(".0").unwrap_or(&text).local_decimal()
}

/// Quantité d'octets : « 1,5 Go » / « 1.5 GB ».
pub fn size(octets: u64) -> String {
    let units: [&str; 6] = if multitool_core::is_en() { ["bytes", "KB", "MB", "GB", "TB", "PB"] } else { ["octets", "Ko", "Mo", "Go", "To", "Po"] };
    let mut value = octets as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < units.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{octets} {}", units[0])
    } else {
        format!("{} {}", trim_decimal(value), units[unit])
    }
}

/// Nom d'un type d'interface (`ifType`).
pub fn if_type(code: i64) -> String {
    let (name, meaning) = match code {
        1 => ("other", tr("autre", "other")),
        6 => ("ethernetCsmacd", "Ethernet"),
        24 => ("softwareLoopback", tr("boucle locale", "loopback")),
        53 => ("propVirtual", tr("virtuelle", "virtual")),
        54 | 62 | 69 | 117 => ("ethernet", tr("Ethernet (variante)", "Ethernet (variant)")),
        71 => ("ieee80211", "Wi-Fi"),
        131 => ("tunnel", "tunnel"),
        135 => ("l2vlan", "VLAN"),
        136 => ("l3ipvlan", tr("VLAN routé", "routed VLAN")),
        161 => ("ieee8023adLag", tr("agrégat de liens", "link aggregate")),
        166 => ("mpls", "MPLS"),
        209 => ("bridge", "pont"),
        other => return tf!("type {other}", "type {other}"),
    };
    format!("{meaning} ({name})")
}

/// État administratif ou opérationnel d'une interface.
pub fn if_status(code: i64) -> &'static str {
    match code {
        1 => tr("actif", "up"),
        2 => tr("inactif", "down"),
        3 => tr("en test", "testing"),
        4 => tr("inconnu", "unknown"),
        5 => tr("en veille", "dormant"),
        6 => tr("absent", "not present"),
        7 => tr("lien coupé en dessous", "lower layer down"),
        _ => "?",
    }
}

/// Couches OSI que l'équipement dit gérer (`sysServices`) : bit n−1 pour la couche n.
pub fn layers(services: i64) -> String {
    let names = [(2, tr("commutateur (couche 2)", "switch (layer 2)")), (3, tr("routeur (couche 3)", "router (layer 3)")), (4, tr("transport (couche 4)", "transport (layer 4)")), (7, tr("applications (couche 7)", "applications (layer 7)"))];
    let found: Vec<&str> = names.iter().filter(|(layer, _)| services & (1 << (layer - 1)) != 0).map(|(_, name)| *name).collect();
    if found.is_empty() {
        tr("non précisé", "unspecified").into()
    } else {
        found.join(", ")
    }
}

/// Fabricant d'après le numéro d'entreprise de `sysObjectID` (1.3.6.1.4.1.<numéro>…).
pub fn vendor(object_id: &Oid) -> Option<&'static str> {
    let base = lookup("enterprises")?;
    let number = *object_id.suffix_after(&base).first()?;
    Some(match number {
        9 => "Cisco",
        11 => "HP / HPE",
        171 => "D-Link",
        236 => "Samsung",
        253 => "Xerox",
        311 => "Microsoft",
        367 => "Ricoh",
        641 => "Lexmark",
        674 => "Dell",
        890 => "Zyxel",
        1248 => "Epson",
        1347 => "Kyocera",
        1602 => "Canon",
        1916 => "Extreme Networks",
        1991 => "Brocade / Foundry",
        2011 => "Huawei",
        2435 => "Brother",
        2636 => "Juniper",
        3902 => "ZTE",
        4526 => "Netgear",
        6876 => "VMware",
        8072 => "Net-SNMP (Linux, BSD…)",
        11863 => "TP-Link",
        12356 => "Fortinet",
        14988 => "MikroTik",
        18334 => "Konica Minolta",
        25461 => "Palo Alto Networks",
        25506 => "H3C",
        41112 => "Ubiquiti",
        _ => return None,
    })
}

/// Nom du type de la valeur, pour le mode « parcourir ».
pub fn kind_name(value: &Value) -> &'static str {
    match value {
        Value::Integer(_) => tr("Entier", "Integer"),
        Value::Text(_) => tr("Texte", "Text"),
        Value::Null => tr("Vide", "Empty"),
        Value::Oid(_) => "OID",
        Value::Ip(_) => tr("Adresse IP", "IP address"),
        Value::Counter32(_) => tr("Compteur 32 bits", "32-bit counter"),
        Value::Gauge32(_) => tr("Jauge", "Gauge"),
        Value::TimeTicks(_) => tr("Durée", "Duration"),
        Value::Opaque(_) => tr("Opaque", "Opaque"),
        Value::Counter64(_) => tr("Compteur 64 bits", "64-bit counter"),
        Value::NoSuchObject | Value::NoSuchInstance | Value::EndOfMibView => tr("Absent", "Missing"),
    }
}

/// Valeur telle qu'on la montre : l'objet dit comment la lire (durée, adresse MAC, type d'interface…).
pub fn describe(oid: &Oid, value: &Value) -> String {
    let under = |name: &str| lookup(name).is_some_and(|base| oid.starts_with(&base));
    match value {
        Value::Text(bytes) if under("ifPhysAddress") => mac(bytes),
        Value::Text(bytes) | Value::Opaque(bytes) => text_or_hex(bytes),
        Value::TimeTicks(t) => uptime(u64::from(*t)),
        Value::Ip(a) => format!("{}.{}.{}.{}", a[0], a[1], a[2], a[3]),
        Value::Oid(o) => {
            let name = name_of(o);
            if name == o.to_string() {
                name
            } else {
                format!("{o} ({name})")
            }
        }
        Value::Integer(n) if under("ifType") => tf!("{n} : {}", "{n}: {}", if_type(*n)),
        Value::Integer(n) if under("ifAdminStatus") || under("ifOperStatus") => tf!("{n} : {}", "{n}: {}", if_status(*n)),
        Value::Integer(n) if under("sysServices") => tf!("{n} : {}", "{n}: {}", layers(*n)),
        Value::Gauge32(n) if under("ifSpeed") => format!("{n} ({})", speed(u64::from(*n))),
        Value::Gauge32(n) if under("ifHighSpeed") => format!("{n} ({})", speed(u64::from(*n) * 1_000_000)),
        Value::Integer(n) => n.to_string(),
        Value::Counter32(n) | Value::Gauge32(n) => n.to_string(),
        Value::Counter64(n) => n.to_string(),
        Value::Null => String::new(),
        Value::NoSuchObject | Value::NoSuchInstance | Value::EndOfMibView => "(absent)".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn oid(text: &str) -> Oid {
        Oid::parse(text).unwrap()
    }

    #[test]
    fn every_listed_object_has_a_valid_oid_and_names_are_unique() {
        for (name, text) in NAMES {
            assert!(Oid::parse(text).is_ok(), "{name} : {text}");
        }
        let mut names: Vec<&str> = NAMES.iter().map(|(n, _)| *n).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), NAMES.len(), "noms en double");
    }

    #[test]
    fn names_are_resolved_both_ways() {
        assert_eq!(name_of(&oid("1.3.6.1.2.1.1.5.0")), "sysName.0");
        assert_eq!(name_of(&oid("1.3.6.1.2.1.2.2.1.2.7")), "ifDescr.7");
        assert_eq!(name_of(&oid("1.3.6.1.2.1.2.2")), "ifTable");
        assert_eq!(name_of(&oid("1.3.6.1.4.1.9.1.1208")), "enterprises.9.1.1208");
        assert_eq!(name_of(&oid("1.3.6.1.6.3")), "1.3.6.1.6.3", "inconnu : tel quel");
        assert_eq!(resolve("sysName.0").unwrap(), oid("1.3.6.1.2.1.1.5.0"));
        assert_eq!(resolve("IFDESCR").unwrap(), oid("1.3.6.1.2.1.2.2.1.2"));
        assert_eq!(resolve("ifDescr.12").unwrap(), oid("1.3.6.1.2.1.2.2.1.2.12"));
        assert_eq!(resolve(".1.3.6.1.2.1.1").unwrap(), oid("1.3.6.1.2.1.1"));
        assert!(resolve("monObjet").unwrap_err().contains("inconnu"));
        assert!(resolve("sysName.x").is_err());
        assert!(resolve("1.3.x").is_err());
    }

    #[test]
    fn durations_sizes_and_speeds_are_written_for_people() {
        assert_eq!(uptime(0), "0 s");
        assert_eq!(uptime(4500), "45 s");
        assert_eq!(uptime(8_640_000), "1 j");
        assert_eq!(uptime(12_345_600), "1 j 10 h");
        assert_eq!(uptime(36_000), "6 min");
        assert_eq!(speed(0), "—");
        assert_eq!(speed(10_000_000), "10 Mb/s");
        assert_eq!(speed(100_000_000), "100 Mb/s");
        assert_eq!(speed(1_000_000_000), "1 Gb/s");
        assert_eq!(speed(2_500_000_000), "2,5 Gb/s");
        assert_eq!(speed(10_000_000_000), "10 Gb/s");
        assert_eq!(speed(64_000), "64 kb/s");
        assert_eq!(size(10), "10 octets");
        assert_eq!(size(1536), "1,5 Ko");
        assert_eq!(size(5 * 1024 * 1024 * 1024), "5 Go");
    }

    #[test]
    fn text_mac_and_layers_are_decoded() {
        assert_eq!(text_or_hex(b"Cisco IOS Software\r\nVersion 15.2\0"), "Cisco IOS Software Version 15.2");
        assert_eq!(text_or_hex(&[0x00, 0x1b, 0x21, 0xff]), "00:1b:21:ff");
        assert_eq!(text_or_hex(&[0xc3, 0x28]), "c3:28", "UTF-8 invalide : en hexadécimal");
        assert_eq!(text_or_hex(&[0, 0, 0, 0, 0, 0]), "00:00:00:00:00:00", "que des zéros : une adresse, pas un texte vide");
        assert_eq!(text_or_hex(b""), "");
        assert_eq!(mac(&[0, 0x1b, 0x21, 0xab, 0xcd, 0xef]), "00:1b:21:ab:cd:ef");
        assert_eq!(mac(&[]), "");
        assert_eq!(layers(72), "transport (couche 4), applications (couche 7)");
        assert_eq!(layers(78), "commutateur (couche 2), routeur (couche 3), transport (couche 4), applications (couche 7)");
        assert_eq!(layers(2), "commutateur (couche 2)");
        assert_eq!(layers(0), "non précisé");
        assert_eq!(if_type(6), "Ethernet (ethernetCsmacd)");
        assert_eq!(if_type(9999), "type 9999");
        assert_eq!(if_status(1), "actif");
        assert_eq!(if_status(2), "inactif");
        assert_eq!(if_status(42), "?");
    }

    #[test]
    fn vendors_come_from_the_enterprise_number() {
        assert_eq!(vendor(&oid("1.3.6.1.4.1.9.1.1208")), Some("Cisco"));
        assert_eq!(vendor(&oid("1.3.6.1.4.1.14988.1")), Some("MikroTik"));
        assert_eq!(vendor(&oid("1.3.6.1.4.1.8072.3.2.10")), Some("Net-SNMP (Linux, BSD…)"));
        assert_eq!(vendor(&oid("1.3.6.1.4.1.99999.1")), None);
        assert_eq!(vendor(&oid("1.3.6.1.2.1.1.2")), None, "pas sous « enterprises »");
    }

    #[test]
    fn values_are_described_according_to_the_object() {
        assert_eq!(describe(&oid("1.3.6.1.2.1.1.3.0"), &Value::TimeTicks(8_640_000)), "1 j");
        assert_eq!(describe(&oid("1.3.6.1.2.1.2.2.1.6.1"), &Value::Text(vec![0, 0x1b, 0x21, 1, 2, 3])), "00:1b:21:01:02:03");
        assert_eq!(describe(&oid("1.3.6.1.2.1.2.2.1.3.1"), &Value::Integer(6)), "6 : Ethernet (ethernetCsmacd)");
        assert_eq!(describe(&oid("1.3.6.1.2.1.2.2.1.8.1"), &Value::Integer(2)), "2 : inactif");
        assert_eq!(describe(&oid("1.3.6.1.2.1.2.2.1.5.1"), &Value::Gauge32(100_000_000)), "100000000 (100 Mb/s)");
        assert_eq!(describe(&oid("1.3.6.1.2.1.31.1.1.1.15.1"), &Value::Gauge32(1000)), "1000 (1 Gb/s)");
        assert_eq!(describe(&oid("1.3.6.1.2.1.1.7.0"), &Value::Integer(76)), "76 : routeur (couche 3), transport (couche 4), applications (couche 7)");
        assert_eq!(describe(&oid("1.3.6.1.2.1.1.2.0"), &Value::Oid(oid("1.3.6.1.4.1.9.1.1208"))), "1.3.6.1.4.1.9.1.1208 (enterprises.9.1.1208)");
        assert_eq!(describe(&oid("1.3.6.1.2.1.4.20.1.1.1"), &Value::Ip([10, 0, 0, 1])), "10.0.0.1");
        assert_eq!(describe(&oid("1.3.6.1.2.1.2.2.1.10.1"), &Value::Counter32(123)), "123");
        assert_eq!(describe(&oid("1.3.6.1.2.1.1.1.0"), &Value::NoSuchObject), "(absent)");
        assert_eq!(kind_name(&Value::Counter64(1)), "Compteur 64 bits");
    }

    #[test]
    fn units_and_states_follow_the_language() {
        multitool_core::with_lang(multitool_core::Lang::En, || {
            assert_eq!(size(512), "512 bytes");
            assert_eq!(size(1536), "1.5 KB");
            assert_eq!(if_status(1), "up");
            assert_eq!(if_status(2), "down");
            assert_eq!(if_type(24), "loopback (softwareLoopback)");
        });
        assert_eq!(size(1536), "1,5 Ko");
        assert_eq!(if_status(1), "actif");
    }

}
