//! « Calculateur de sous-réseaux » : à partir de `192.168.1.10/24` (ou `adresse masque`), donne réseau, masque,
//! diffusion, plage utilisable et nombre de machines ; sait aussi découper un réseau en sous-réseaux. IPv4 et IPv6.
//! Calcul pur : aucun accès au réseau.

use std::net::{Ipv4Addr, Ipv6Addr};

use multitool_core::{Field, Grid, Input, Output, Utility, UtilityError, UtilityInfo};
use serde_json::json;

pub fn register(registry: &mut multitool_core::Registry) {
    registry.register(Box::new(SubnetCalc));
}

pub struct SubnetCalc;

const MAX_ROWS: u128 = 256;

impl Utility for SubnetCalc {
    fn info(&self) -> UtilityInfo {
        UtilityInfo::new(
            "subnet_calc",
            "Calculateur de sous-réseaux",
            "Réseau, masque, diffusion, plage d'adresses utilisables et nombre de machines d'un réseau IPv4 ou IPv6, avec découpage en sous-réseaux.",
            "Réseau",
        ).order(160)
    }

    fn fields(&self) -> Vec<Field> {
        vec![
            Field::text("network", "Réseau")
                .default_value(json!("192.168.1.10/24"))
                .placeholder("192.168.1.10/24, 10.0.0.1 255.255.0.0 ou 2001:db8::/32"),
            Field::number("split", "Découper en sous-réseaux de longueur /")
                .placeholder("ex. 26 pour des /26")
                .range(1.0, 128.0)
                .optional(),
        ]
    }

    fn run(&self, input: &Input) -> Result<Output, UtilityError> {
        let net = parse_network(&input.string("network")).map_err(UtilityError::InvalidInput)?;
        let split = input.number("split").map(|n| n as u32);
        describe(&net, split).map_err(UtilityError::InvalidInput)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Net {
    V4 { addr: u32, prefix: u32 },
    V6 { addr: u128, prefix: u32 },
}

fn mask_v4(prefix: u32) -> u32 {
    if prefix == 0 { 0 } else { u32::MAX << (32 - prefix) }
}

fn mask_v6(prefix: u32) -> u128 {
    if prefix == 0 { 0 } else { u128::MAX << (128 - prefix) }
}

/// Accepte `a.b.c.d/24`, `a.b.c.d/255.255.255.0`, `a.b.c.d 255.255.255.0`, `ipv6/64`.
pub fn parse_network(text: &str) -> Result<Net, String> {
    let text = text.trim();
    if text.is_empty() {
        return Err("Saisissez un réseau, par exemple 192.168.1.10/24.".into());
    }
    let (addr_part, mask_part) = match text.split_once('/') {
        Some((a, m)) => (a.trim(), Some(m.trim())),
        None => match text.split_whitespace().collect::<Vec<_>>().as_slice() {
            [a] => (*a, None),
            [a, m] => (*a, Some(*m)),
            _ => return Err("Format non reconnu : utilisez adresse/longueur (192.168.1.10/24) ou adresse et masque.".into()),
        },
    };
    if let Ok(v4) = addr_part.parse::<Ipv4Addr>() {
        let Some(mask) = mask_part else {
            return Err("Ajoutez la longueur du masque, par exemple /24, ou un masque comme 255.255.255.0.".into());
        };
        let prefix = if let Ok(n) = mask.parse::<u32>() {
            if n > 32 {
                return Err("Pour l'IPv4, la longueur du masque va de 0 à 32.".into());
            }
            n
        } else if let Ok(m) = mask.parse::<Ipv4Addr>() {
            let bits = u32::from(m);
            // Un masque valide est une suite de 1 puis de 0 ; on accepte aussi un masque inverse (wildcard).
            if bits.leading_ones() + bits.trailing_zeros() == 32 {
                bits.leading_ones()
            } else if (!bits).leading_ones() + (!bits).trailing_zeros() == 32 {
                (!bits).leading_ones()
            } else {
                return Err(format!("« {mask} » n'est pas un masque de sous-réseau valide (suite de 1 puis de 0)."));
            }
        } else {
            return Err(format!("Masque « {mask} » non reconnu."));
        };
        return Ok(Net::V4 { addr: u32::from(v4), prefix });
    }
    if let Ok(v6) = addr_part.parse::<Ipv6Addr>() {
        let Some(mask) = mask_part else {
            return Err("Ajoutez la longueur du préfixe IPv6, par exemple /64.".into());
        };
        let prefix: u32 = mask.parse().map_err(|_| format!("Longueur « {mask} » non reconnue (0 à 128)."))?;
        if prefix > 128 {
            return Err("Pour l'IPv6, la longueur du préfixe va de 0 à 128.".into());
        }
        return Ok(Net::V6 { addr: u128::from(v6), prefix });
    }
    Err(format!("« {addr_part} » n'est pas une adresse IPv4 ou IPv6 valide."))
}

fn group(n: u128) -> String {
    let s = n.to_string();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i).is_multiple_of(3) {
            out.push('\u{202f}');
        }
        out.push(c);
    }
    out
}

fn kind_v4(a: Ipv4Addr) -> &'static str {
    let o = a.octets();
    if a.is_unspecified() { "Adresse non spécifiée (0.0.0.0)" }
    else if a.is_loopback() { "Boucle locale (cette machine)" }
    else if a.is_private() { "Privée (réseau local, RFC 1918)" }
    else if o[0] == 100 && (64..128).contains(&o[1]) { "Partagée opérateur (CGNAT, RFC 6598)" }
    else if a.is_link_local() { "Lien local (APIPA : pas de serveur DHCP trouvé)" }
    else if a.is_multicast() { "Multidiffusion (multicast)" }
    else if o[0] == 192 && o[1] == 0 && o[2] == 2 || o[0] == 198 && o[1] == 51 && o[2] == 100 || o[0] == 203 && o[1] == 0 && o[2] == 113 { "Documentation (exemples)" }
    else if o[0] >= 240 { "Réservée" }
    else { "Publique (routable sur internet)" }
}

fn kind_v6(a: Ipv6Addr) -> &'static str {
    let s = a.segments();
    if a.is_unspecified() { "Adresse non spécifiée (::)" }
    else if a.is_loopback() { "Boucle locale (::1)" }
    else if a.is_multicast() { "Multidiffusion (ff00::/8)" }
    else if s[0] & 0xffc0 == 0xfe80 { "Lien local (fe80::/10)" }
    else if s[0] & 0xfe00 == 0xfc00 { "Unique locale (privée, fc00::/7)" }
    else if s[0] == 0x2001 && s[1] == 0x0db8 { "Documentation (2001:db8::/32)" }
    else if s[0] & 0xe000 == 0x2000 { "Unicast global (routable sur internet)" }
    else { "Autre / réservée" }
}

pub fn describe(net: &Net, split: Option<u32>) -> Result<Output, String> {
    match *net {
        Net::V4 { addr, prefix } => {
            let mask = mask_v4(prefix);
            let network = addr & mask;
            let broadcast = network | !mask;
            let total = 1u128 << (32 - prefix);
            let (first, last, hosts) = match prefix {
                32 => (network, network, 1u128),
                31 => (network, broadcast, 2),
                _ => (network + 1, broadcast - 1, total - 2),
            };
            let ip = |n: u32| Ipv4Addr::from(n).to_string();
            let mut rows = vec![
                ("Adresse saisie".to_string(), ip(addr)),
                ("Réseau".into(), format!("{}/{prefix}", ip(network))),
                ("Masque".into(), ip(mask)),
                ("Masque inverse (wildcard)".into(), ip(!mask)),
                ("Adresse de diffusion".into(), if prefix >= 31 { "— (pas de diffusion sur ce masque)".into() } else { ip(broadcast) }),
                ("Première adresse utilisable".into(), ip(first)),
                ("Dernière adresse utilisable".into(), ip(last)),
                ("Adresses au total".into(), group(total)),
                ("Machines utilisables".into(), group(hosts)),
                ("Type".into(), kind_v4(Ipv4Addr::from(addr)).into()),
                ("Masque en binaire".into(), format!("{:032b}", mask).as_bytes().chunks(8).map(|c| String::from_utf8_lossy(c).into_owned()).collect::<Vec<_>>().join(".")),
            ];
            if prefix == 31 { rows.push(("Remarque".into(), "Un /31 relie deux machines sans adresse de réseau ni de diffusion (RFC 3021).".into())); }
            if prefix == 32 { rows.push(("Remarque".into(), "Un /32 désigne une seule machine.".into())); }
            let mut out = Output::table(rows);
            if let Some(sp) = split {
                if sp <= prefix || sp > 32 {
                    return Err(format!("Pour découper un /{prefix}, choisissez une longueur entre {} et 32.", prefix + 1));
                }
                let count = 1u128 << (sp - prefix);
                let size = 1u64 << (32 - sp);
                let mut grid = Grid::new(&["Sous-réseau", "Première adresse", "Dernière adresse", "Diffusion", "Machines"]);
                for i in 0..count.min(MAX_ROWS) {
                    let n = network + (i as u32).wrapping_mul(size as u32);
                    let b = n | !mask_v4(sp);
                    let (f, l, h) = match sp { 32 => (n, n, 1u64), 31 => (n, b, 2), _ => (n + 1, b - 1, size - 2) };
                    grid.push(vec![format!("{}/{sp}", ip(n)), ip(f), ip(l), if sp >= 31 { "—".into() } else { ip(b) }, h.to_string()]);
                }
                out = out.with_grid(grid);
                out = out.with_text(format!(
                    "{} sous-réseau(x) de /{sp}, chacun de {} adresses{}.",
                    group(count),
                    group(u128::from(size)),
                    if count > MAX_ROWS { format!(" (les {MAX_ROWS} premiers sont affichés)") } else { String::new() }
                ));
            }
            Ok(out)
        }
        Net::V6 { addr, prefix } => {
            let mask = mask_v6(prefix);
            let network = addr & mask;
            let last = network | !mask;
            let total = if prefix == 0 { None } else { Some(1u128 << (128 - prefix)) };
            let ip = |n: u128| Ipv6Addr::from(n).to_string();
            let mut out = Output::table(vec![
                ("Adresse saisie".to_string(), ip(addr)),
                ("Préfixe".into(), format!("{}/{prefix}", ip(network))),
                ("Première adresse".into(), ip(network)),
                ("Dernière adresse".into(), ip(last)),
                ("Adresses au total".into(), match total { Some(t) => group(t), None => "2^128 (toutes)".into() }),
                ("Réseaux /64 contenus".into(), if prefix <= 64 { if 64 - prefix >= 64 { "2^64 ou plus".into() } else { group(1u128 << (64 - prefix)) } } else { "— (plus petit qu'un /64)".into() }),
                ("Type".into(), kind_v6(Ipv6Addr::from(addr)).into()),
            ]);
            if let Some(sp) = split {
                if sp <= prefix || sp > 128 {
                    return Err(format!("Pour découper un /{prefix}, choisissez une longueur entre {} et 128.", prefix + 1));
                }
                let diff = sp - prefix;
                let count = if diff >= 127 { u128::MAX } else { 1u128 << diff };
                let mut grid = Grid::new(&["Sous-réseau", "Première adresse", "Dernière adresse"]);
                for i in 0..count.min(MAX_ROWS) {
                    let n = network | (i << (128 - sp));
                    grid.push(vec![format!("{}/{sp}", ip(n)), ip(n), ip(n | !mask_v6(sp))]);
                }
                out = out.with_grid(grid).with_text(format!(
                    "{} sous-réseau(x) de /{sp}{}.",
                    if diff >= 127 { "un nombre immense de".to_string() } else { group(count) },
                    if count > MAX_ROWS { format!(" (les {MAX_ROWS} premiers sont affichés)") } else { String::new() }
                ));
            }
            Ok(out)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn table(text: &str, split: Option<u32>) -> std::collections::HashMap<String, String> {
        describe(&parse_network(text).unwrap(), split).unwrap().table.into_iter().map(|e| (e.label, e.value)).collect()
    }

    #[test]
    fn classic_slash_24() {
        let t = table("192.168.1.10/24", None);
        assert_eq!(t["Réseau"], "192.168.1.0/24");
        assert_eq!(t["Masque"], "255.255.255.0");
        assert_eq!(t["Masque inverse (wildcard)"], "0.0.0.255");
        assert_eq!(t["Adresse de diffusion"], "192.168.1.255");
        assert_eq!(t["Première adresse utilisable"], "192.168.1.1");
        assert_eq!(t["Dernière adresse utilisable"], "192.168.1.254");
        assert_eq!(t["Machines utilisables"], "254");
        assert!(t["Type"].starts_with("Privée"));
        assert_eq!(t["Masque en binaire"], "11111111.11111111.11111111.00000000");
    }

    #[test]
    fn mask_notations_are_equivalent() {
        for text in ["10.1.2.3/255.255.0.0", "10.1.2.3 255.255.0.0", "10.1.2.3/16", "10.1.2.3 0.0.255.255"] {
            assert_eq!(parse_network(text).unwrap(), Net::V4 { addr: 0x0a01_0203, prefix: 16 }, "{text}");
        }
    }

    #[test]
    fn edge_prefixes() {
        assert_eq!(table("10.0.0.0/8", None)["Machines utilisables"], "16\u{202f}777\u{202f}214");
        let t31 = table("10.0.0.0/31", None);
        assert_eq!(t31["Machines utilisables"], "2");
        assert_eq!(t31["Première adresse utilisable"], "10.0.0.0");
        let t32 = table("8.8.8.8/32", None);
        assert_eq!(t32["Machines utilisables"], "1");
        assert!(t32["Type"].starts_with("Publique"));
        assert_eq!(table("0.0.0.0/0", None)["Adresses au total"], "4\u{202f}294\u{202f}967\u{202f}296");
    }

    #[test]
    fn address_kinds() {
        assert!(table("100.64.0.1/10", None)["Type"].contains("CGNAT"));
        assert!(table("169.254.3.4/16", None)["Type"].contains("APIPA"));
        assert!(table("127.0.0.1/8", None)["Type"].starts_with("Boucle"));
    }

    #[test]
    fn splitting_into_subnets() {
        let out = describe(&parse_network("192.168.1.0/24").unwrap(), Some(26)).unwrap();
        let g = out.grid.unwrap();
        assert_eq!(g.rows.len(), 4);
        assert_eq!(g.rows[1][0], "192.168.1.64/26");
        assert_eq!(g.rows[3][2], "192.168.1.254");
        assert!(out.text.starts_with("4 sous-réseau"));
        let big = describe(&parse_network("10.0.0.0/8").unwrap(), Some(24)).unwrap();
        assert_eq!(big.grid.unwrap().rows.len(), 256);
        assert!(big.text.contains("premiers"));
        assert!(describe(&parse_network("10.0.0.0/24").unwrap(), Some(24)).is_err());
        assert!(describe(&parse_network("10.0.0.0/24").unwrap(), Some(33)).is_err());
    }

    #[test]
    fn ipv6() {
        let t = table("2001:db8:abcd:12::1/64", None);
        assert_eq!(t["Préfixe"], "2001:db8:abcd:12::/64");
        assert_eq!(t["Dernière adresse"], "2001:db8:abcd:12:ffff:ffff:ffff:ffff");
        assert!(t["Type"].starts_with("Documentation"));
        let out = describe(&parse_network("2001:db8::/32").unwrap(), Some(34)).unwrap();
        let g = out.grid.unwrap();
        assert_eq!(g.rows.len(), 4);
        assert_eq!(g.rows[1][0], "2001:db8:4000::/34");
        assert!(table("fe80::1/10", None)["Type"].starts_with("Lien local"));
        assert_eq!(table("::/0", None)["Adresses au total"], "2^128 (toutes)");
    }

    #[test]
    fn invalid_input_gives_readable_errors() {
        for bad in ["", "abc", "192.168.1.1", "192.168.1.1/33", "192.168.1.1/255.0.255.0", "300.1.1.1/24", "1.2.3.4 5 6", "2001:db8::/129", "2001:db8::"] {
            assert!(parse_network(bad).is_err(), "{bad}");
        }
        assert!(parse_network("192.168.1.1").unwrap_err().contains("masque"));
    }
}
