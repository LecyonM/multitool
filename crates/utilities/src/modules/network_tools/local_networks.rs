//! Réseaux auxquels la machine est connectée (cartes réseau, Wi-Fi, VPN…).
//!
//! Lecture seule, sans envoyer le moindre paquet : on interroge la liste des interfaces du système.

use std::net::Ipv4Addr;

use super::targets::MAX_HOSTS;

/// Un réseau IPv4 déduit d'une interface : `192.168.1.0/24` sur « Wi-Fi ».
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalNetwork {
    pub interface: String,
    pub cidr: String,
}

/// Réseaux des interfaces actives de la machine, sans doublon.
pub fn detect() -> Vec<LocalNetwork> {
    let interfaces = if_addrs::get_if_addrs().unwrap_or_default();
    let raw: Vec<(String, Ipv4Addr, Ipv4Addr)> = interfaces
        .into_iter()
        .filter_map(|interface| match interface.addr {
            if_addrs::IfAddr::V4(v4) => Some((interface.name, v4.ip, v4.netmask)),
            if_addrs::IfAddr::V6(_) => None,
        })
        .collect();
    from_interfaces(&raw)
}

/// Cœur testable de [`detect`] : `(nom, adresse, masque)` → réseaux à proposer.
pub fn from_interfaces(interfaces: &[(String, Ipv4Addr, Ipv4Addr)]) -> Vec<LocalNetwork> {
    let mut found: Vec<LocalNetwork> = Vec::new();
    for (name, ip, mask) in interfaces {
        if ip.is_loopback() || ip.is_unspecified() || ip.is_link_local() || ip.is_multicast() {
            continue;
        }
        let Some(cidr) = network_of(*ip, *mask) else {
            continue;
        };
        if !found.iter().any(|network| network.cidr == cidr) {
            found.push(LocalNetwork {
                interface: name.clone(),
                cidr,
            });
        }
    }
    found
}

/// Réseau `a.b.c.0/n` contenant `ip`. Un masque non contigu ou une liaison point à point
/// (/32) n'a pas de réseau à scanner ; un réseau plus grand que le maximum accepté par le
/// scanner est ramené au /24 de la machine.
fn network_of(ip: Ipv4Addr, mask: Ipv4Addr) -> Option<String> {
    let mask = u32::from(mask);
    let prefix = mask.leading_ones();
    if mask.count_ones() != prefix || prefix >= 32 || prefix == 0 {
        return None;
    }
    let max_prefix_bits = 32 - (MAX_HOSTS.trailing_zeros());
    let prefix = if prefix < max_prefix_bits { 24 } else { prefix };
    let mask = u32::MAX << (32 - prefix);
    Some(format!("{}/{prefix}", Ipv4Addr::from(u32::from(ip) & mask)))
}

/// Ajoute à la saisie actuelle les réseaux absents, sans toucher à ce que l'utilisateur a écrit.
/// Renvoie le nouveau texte et la liste des réseaux réellement ajoutés.
pub fn merge_into_field(current: &str, networks: &[LocalNetwork]) -> (String, Vec<LocalNetwork>) {
    let existing: Vec<&str> = current
        .split(|c: char| c == ',' || c == ';' || c.is_whitespace())
        .filter(|part| !part.is_empty())
        .collect();
    let added: Vec<LocalNetwork> = networks
        .iter()
        .filter(|network| !existing.contains(&network.cidr.as_str()))
        .cloned()
        .collect();
    let mut value = current.trim().trim_end_matches([',', ';']).trim_end().to_string();
    for network in &added {
        if !value.is_empty() {
            value.push_str(", ");
        }
        value.push_str(&network.cidr);
    }
    (value, added)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn iface(name: &str, ip: [u8; 4], mask: [u8; 4]) -> (String, Ipv4Addr, Ipv4Addr) {
        (name.into(), Ipv4Addr::from(ip), Ipv4Addr::from(mask))
    }

    fn cidrs(list: &[LocalNetwork]) -> Vec<&str> {
        list.iter().map(|n| n.cidr.as_str()).collect()
    }

    #[test]
    fn interfaces_become_networks_and_useless_ones_are_skipped() {
        let found = from_interfaces(&[
            iface("lo", [127, 0, 0, 1], [255, 0, 0, 0]),
            iface("Ethernet", [192, 168, 1, 42], [255, 255, 255, 0]),
            iface("Wi-Fi", [192, 168, 1, 77], [255, 255, 255, 0]), // même réseau : une seule fois
            iface("VPN", [10, 8, 3, 6], [255, 255, 252, 0]),
            iface("APIPA", [169, 254, 10, 2], [255, 255, 0, 0]),
            iface("PPP", [10, 9, 9, 9], [255, 255, 255, 255]),
            iface("Cassé", [10, 1, 1, 1], [255, 0, 255, 0]),
        ]);
        assert_eq!(cidrs(&found), ["192.168.1.0/24", "10.8.0.0/22"]);
        assert_eq!(found[0].interface, "Ethernet");
    }

    #[test]
    fn a_huge_network_is_reduced_to_the_machines_own_24() {
        let found = from_interfaces(&[iface("LAN", [10, 20, 30, 40], [255, 0, 0, 0])]);
        assert_eq!(cidrs(&found), ["10.20.30.0/24"]);
        let found = from_interfaces(&[iface("LAN", [172, 16, 5, 9], [255, 255, 240, 0])]);
        assert_eq!(cidrs(&found), ["172.16.0.0/20"]); // /20 = exactement le maximum
    }

    #[test]
    fn merging_keeps_the_users_text_and_skips_duplicates() {
        let networks = from_interfaces(&[
            iface("A", [192, 168, 1, 5], [255, 255, 255, 0]),
            iface("B", [10, 0, 0, 5], [255, 255, 255, 0]),
        ]);
        let (value, added) = merge_into_field("192.168.1.0/24", &networks);
        assert_eq!(value, "192.168.1.0/24, 10.0.0.0/24");
        assert_eq!(added.len(), 1);

        let (value, added) = merge_into_field("", &networks);
        assert_eq!(value, "192.168.1.0/24, 10.0.0.0/24");
        assert_eq!(added.len(), 2);

        let (value, added) = merge_into_field("172.16.0.9-20,", &networks);
        assert_eq!(value, "172.16.0.9-20, 192.168.1.0/24, 10.0.0.0/24");
        assert_eq!(added.len(), 2);

        let (value, added) = merge_into_field("10.0.0.0/24 192.168.1.0/24", &networks);
        assert_eq!(value, "10.0.0.0/24 192.168.1.0/24");
        assert!(added.is_empty());
    }

    #[test]
    fn the_real_machine_gives_valid_scanner_targets() {
        // Dans un conteneur sans réseau la liste peut être vide : on vérifie seulement la validité.
        for network in detect() {
            assert!(super::super::targets::parse_targets(&network.cidr).is_ok(), "{network:?}");
        }
    }
}
