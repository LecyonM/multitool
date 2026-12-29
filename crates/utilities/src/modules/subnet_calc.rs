//! « Calculateur de sous-réseaux » : à partir de `192.168.1.10/24` (ou `adresse masque`), donne réseau, masque,
//! diffusion, plage utilisable et nombre de machines ; sait aussi découper un réseau en sous-réseaux. IPv4 et IPv6.
//! Calcul pur : aucun accès au réseau.

use std::net::{Ipv4Addr, Ipv6Addr};

use multitool_core::i18n::tr;
use multitool_core::tf;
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
            tr("Calculateur de sous-réseaux", "Subnet calculator"),
            tr("Réseau, masque, diffusion, plage d'adresses utilisables et nombre de machines d'un réseau IPv4 ou IPv6, avec découpage en sous-réseaux.", "Network, mask, broadcast, usable address range and number of hosts of an IPv4 or IPv6 network, with subnet splitting."),
            "Réseau",
        ).order(160)
    }

    fn fields(&self) -> Vec<Field> {
        vec![
            Field::text("network", tr("Réseau", "Network"))
                .default_value(json!("192.168.1.10/24"))
                .placeholder(tr("192.168.1.10/24, 10.0.0.1 255.255.0.0 ou 2001:db8::/32", "192.168.1.10/24, 10.0.0.1 255.255.0.0 or 2001:db8::/32")),
            Field::number("split", tr("Découper en sous-réseaux de longueur /", "Split into subnets of length /"))
                .placeholder(tr("ex. 26 pour des /26", "e.g. 26 for /26s"))
                .range(1.0, 128.0)
                .optional().advanced(),
            Field::textarea("vlsm", tr("Ou découper selon des besoins (IPv4) : nombre de machines, un par ligne", "Or split by needs (IPv4): number of hosts, one per line"))
                .placeholder("100\n50\n20\n2")
                .optional().advanced(),
            Field::text("other", tr("Comparer avec un autre réseau (inclusion, chevauchement)", "Compare with another network (containment, overlap)"))
                .placeholder(tr("10.0.0.0/16 ou 192.168.1.128/25", "10.0.0.0/16 or 192.168.1.128/25"))
                .optional().advanced(),
        ]
    }

    fn run(&self, input: &Input) -> Result<Output, UtilityError> {
        let net = parse_network(&input.string("network")).map_err(UtilityError::InvalidInput)?;
        let split = input.number("split").map(|n| n as u32);
        let needs = input.string("vlsm");
        let other = input.string("other");
        let split = if needs.trim().is_empty() { split } else { None };
        let mut out = describe(&net, split).map_err(UtilityError::InvalidInput)?;
        if !needs.trim().is_empty() {
            let Net::V4 { addr, prefix } = net else {
                return Err(UtilityError::InvalidInput(tr("Le découpage par besoins ne gère que l'IPv4.", "Splitting by needs only handles IPv4.").into()));
            };
            let list = parse_needs(&needs).map_err(UtilityError::InvalidInput)?;
            let plan = vlsm(addr & mask_v4(prefix), prefix, &list).map_err(UtilityError::InvalidInput)?;
            let mut grid = Grid::new(&[tr("Besoin", "Need"), tr("Sous-réseau", "Subnet"), tr("Première adresse", "First address"), tr("Dernière adresse", "Last address"), tr("Diffusion", "Broadcast"), tr("Machines possibles", "Possible hosts")]);
            let mut allocated = 0u64;
            for a in &plan {
                grid.push(vec![
                    a.need.to_string(),
                    format!("{}/{}", Ipv4Addr::from(a.start), a.prefix),
                    Ipv4Addr::from(a.start + 1).to_string(),
                    Ipv4Addr::from(a.start + a.size - 2).to_string(),
                    Ipv4Addr::from(a.start + a.size - 1).to_string(),
                    (a.size - 2).to_string(),
                ]);
                allocated += u64::from(a.size);
            }
            out.grid = Some(grid);
            let total = 1u64 << (32 - prefix);
            out.text.push_str(&tf!(
                "Plan VLSM : les besoins sont servis du plus grand au plus petit pour ne gaspiller aucune adresse. {allocated} adresses attribuées sur {total} ({} libres).", "VLSM plan: needs are served from largest to smallest so that no address is wasted. {allocated} addresses assigned out of {total} ({} free).",
                total - allocated
            ));
        }
        if !other.trim().is_empty() {
            let second = parse_network(&other).map_err(UtilityError::InvalidInput)?;
            if !out.text.is_empty() {
                out.text.push_str("\n\n");
            }
            out.text.push_str(&compare(&net, &second));
        }
        Ok(out)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Net {
    V4 { addr: u32, prefix: u32 },
    V6 { addr: u128, prefix: u32 },
}

/// Masque IPv4 d'un préfixe (24 donne 255.255.255.0) sous forme d'entier.
fn mask_v4(prefix: u32) -> u32 {
    if prefix == 0 { 0 } else { u32::MAX << (32 - prefix) }
}

/// Masque IPv6 d'un préfixe sous forme d'entier de 128 bits.
fn mask_v6(prefix: u32) -> u128 {
    if prefix == 0 { 0 } else { u128::MAX << (128 - prefix) }
}

/// Accepte `a.b.c.d/24`, `a.b.c.d/255.255.255.0`, `a.b.c.d 255.255.255.0`, `ipv6/64`.
pub fn parse_network(text: &str) -> Result<Net, String> {
    let text = text.trim();
    if text.is_empty() {
        return Err(tr("Saisissez un réseau, par exemple 192.168.1.10/24.", "Enter a network, for example 192.168.1.10/24.").into());
    }
    let (addr_part, mask_part) = match text.split_once('/') {
        Some((a, m)) => (a.trim(), Some(m.trim())),
        None => match text.split_whitespace().collect::<Vec<_>>().as_slice() {
            [a] => (*a, None),
            [a, m] => (*a, Some(*m)),
            _ => return Err(tr("Format non reconnu : utilisez adresse/longueur (192.168.1.10/24) ou adresse et masque.", "Unrecognized format: use address/length (192.168.1.10/24) or address and mask.").into()),
        },
    };
    if let Ok(v4) = addr_part.parse::<Ipv4Addr>() {
        let Some(mask) = mask_part else {
            return Err(tr("Ajoutez la longueur du masque, par exemple /24, ou un masque comme 255.255.255.0.", "Add the mask length, for example /24, or a mask such as 255.255.255.0.").into());
        };
        let prefix = if let Ok(n) = mask.parse::<u32>() {
            if n > 32 {
                return Err(tr("Pour l'IPv4, la longueur du masque va de 0 à 32.", "For IPv4, the mask length ranges from 0 to 32.").into());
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
                return Err(tf!("« {mask} » n'est pas un masque de sous-réseau valide (suite de 1 puis de 0).", "“{mask}” is not a valid subnet mask (a run of 1s then 0s)."));
            }
        } else {
            return Err(tf!("Masque « {mask} » non reconnu.", "Unrecognized mask “{mask}”."));
        };
        return Ok(Net::V4 { addr: u32::from(v4), prefix });
    }
    if let Ok(v6) = addr_part.parse::<Ipv6Addr>() {
        let Some(mask) = mask_part else {
            return Err(tr("Ajoutez la longueur du préfixe IPv6, par exemple /64.", "Add the IPv6 prefix length, for example /64.").into());
        };
        let prefix: u32 = mask.parse().map_err(|_| tf!("Longueur « {mask} » non reconnue (0 à 128).", "Unrecognized length “{mask}” (0 to 128)."))?;
        if prefix > 128 {
            return Err(tr("Pour l'IPv6, la longueur du préfixe va de 0 à 128.", "For IPv6, the prefix length ranges from 0 to 128.").into());
        }
        return Ok(Net::V6 { addr: u128::from(v6), prefix });
    }
    Err(tf!("« {addr_part} » n'est pas une adresse IPv4 ou IPv6 valide.", "“{addr_part}” is not a valid IPv4 or IPv6 address."))
}

/// Nombre avec séparateurs de milliers (espaces en français, virgules en anglais), pour les grands réseaux IPv6.
fn group(n: u128) -> String {
    let s = n.to_string();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i).is_multiple_of(3) {
            out.push_str(tr("\u{202f}", ","));
        }
        out.push(c);
    }
    out
}

/// Nature d'une adresse IPv4 : privée, locale, multicast, documentation, publique…
fn kind_v4(a: Ipv4Addr) -> &'static str {
    let o = a.octets();
    if a.is_unspecified() { tr("Adresse non spécifiée (0.0.0.0)", "Unspecified address (0.0.0.0)") }
    else if a.is_loopback() { tr("Boucle locale (cette machine)", "Loopback (this machine)") }
    else if a.is_private() { tr("Privée (réseau local, RFC 1918)", "Private (local network, RFC 1918)") }
    else if o[0] == 100 && (64..128).contains(&o[1]) { tr("Partagée opérateur (CGNAT, RFC 6598)", "Carrier-shared (CGNAT, RFC 6598)") }
    else if a.is_link_local() { tr("Lien local (APIPA : pas de serveur DHCP trouvé)", "Link-local (APIPA: no DHCP server found)") }
    else if a.is_multicast() { tr("Multidiffusion (multicast)", "Multicast") }
    else if o[0] == 192 && o[1] == 0 && o[2] == 2 || o[0] == 198 && o[1] == 51 && o[2] == 100 || o[0] == 203 && o[1] == 0 && o[2] == 113 { tr("Documentation (exemples)", "Documentation (examples)") }
    else if o[0] >= 240 { tr("Réservée", "Reserved") }
    else { tr("Publique (routable sur internet)", "Public (routable on the internet)") }
}

/// Nature d'une adresse IPv6 : locale, multicast, documentation, publique…
fn kind_v6(a: Ipv6Addr) -> &'static str {
    let s = a.segments();
    if a.is_unspecified() { tr("Adresse non spécifiée (::)", "Unspecified address (::)") }
    else if a.is_loopback() { tr("Boucle locale (::1)", "Loopback (::1)") }
    else if a.is_multicast() { tr("Multidiffusion (ff00::/8)", "Multicast (ff00::/8)") }
    else if s[0] & 0xffc0 == 0xfe80 { tr("Lien local (fe80::/10)", "Link-local (fe80::/10)") }
    else if s[0] & 0xfe00 == 0xfc00 { tr("Unique locale (privée, fc00::/7)", "Unique local (private, fc00::/7)") }
    else if s[0] == 0x2001 && s[1] == 0x0db8 { tr("Documentation (2001:db8::/32)", "Documentation (2001:db8::/32)") }
    else if s[0] & 0xe000 == 0x2000 { tr("Unicast global (routable sur internet)", "Global unicast (routable on the internet)") }
    else { tr("Autre / réservée", "Other / reserved") }
}

/// Plage d'adresses couverte (début, fin) sur 128 bits, pour comparer IPv4 et IPv6 de la même manière.
fn range(net: &Net) -> (bool, u128, u128) {
    match *net {
        Net::V4 { addr, prefix } => {
            let start = u128::from(addr & mask_v4(prefix));
            (false, start, start + (1u128 << (32 - prefix)) - 1)
        }
        Net::V6 { addr, prefix } => {
            let start = addr & mask_v6(prefix);
            let size_minus_one = if prefix == 0 { u128::MAX } else { (1u128 << (128 - prefix)) - 1 };
            (true, start, start + size_minus_one)
        }
    }
}

/// Dit si deux réseaux sont identiques, imbriqués, qui se chevauchent ou disjoints.
pub fn compare(a: &Net, b: &Net) -> String {
    let (v6a, a1, a2) = range(a);
    let (v6b, b1, b2) = range(b);
    if v6a != v6b {
        return tr("Comparaison : un réseau IPv4 et un réseau IPv6 ne peuvent pas se chevaucher.", "Comparison: an IPv4 network and an IPv6 network cannot overlap.").into();
    }
    if (a1, a2) == (b1, b2) {
        tr("Comparaison : les deux réseaux sont identiques.", "Comparison: the two networks are identical.").into()
    } else if b1 >= a1 && b2 <= a2 {
        tr("Comparaison : le second réseau est entièrement contenu dans le premier.", "Comparison: the second network is entirely contained in the first.").into()
    } else if a1 >= b1 && a2 <= b2 {
        tr("Comparaison : le premier réseau est entièrement contenu dans le second.", "Comparison: the first network is entirely contained in the second.").into()
    } else if a1 <= b2 && b1 <= a2 {
        tr("Comparaison : les réseaux se chevauchent partiellement (conflit d'adresses probable).", "Comparison: the networks partially overlap (address conflict likely).").into()
    } else {
        tr("Comparaison : les réseaux sont distincts, sans adresse en commun.", "Comparison: the networks are distinct, with no address in common.").into()
    }
}

/// Un sous-réseau attribué par le calcul VLSM.
#[derive(Debug, PartialEq, Eq)]
pub struct Allocation {
    pub need: u32,
    pub start: u32,
    pub prefix: u32,
    pub size: u32,
}

/// Lit une liste de besoins (nombres de machines) séparés par retours à la ligne, espaces ou virgules.
pub fn parse_needs(text: &str) -> Result<Vec<u32>, String> {
    let needs: Result<Vec<u32>, _> = text
        .split(|c: char| c.is_whitespace() || c == ',' || c == ';')
        .filter(|s| !s.is_empty())
        .map(|s| s.parse::<u32>().ok().filter(|n| *n > 0).ok_or(tf!("« {s} » n'est pas un nombre de machines valide.", "“{s}” is not a valid number of hosts.")))
        .collect();
    let needs = needs?;
    if needs.len() > 256 {
        return Err(tr("256 besoins au plus.", "At most 256 needs.").into());
    }
    Ok(needs)
}

/// Attribue à chaque besoin le plus petit sous-réseau qui convient (+2 adresses réseau/diffusion), du plus grand au plus petit.
pub fn vlsm(network: u32, prefix: u32, needs: &[u32]) -> Result<Vec<Allocation>, String> {
    let mut sorted = needs.to_vec();
    sorted.sort_unstable_by(|a, b| b.cmp(a));
    let total = 1u64 << (32 - prefix);
    let mut next = 0u64;
    let mut plan = Vec::new();
    for need in sorted {
        let wanted = u64::from(need) + 2;
        let size = wanted.next_power_of_two().max(4);
        if size > total {
            return Err(tf!("Le besoin de {need} machines ne tient pas dans un /{prefix}.", "A need of {need} hosts does not fit in a /{prefix}."));
        }
        if next + size > total {
            return Err(tf!("Plus de place : il manque des adresses pour servir {need} machines dans ce /{prefix}.", "No room left: addresses are missing to serve {need} hosts in this /{prefix}."));
        }
        let new_prefix = 32 - size.trailing_zeros();
        plan.push(Allocation { need, start: network + next as u32, prefix: new_prefix, size: size as u32 });
        next += size;
    }
    Ok(plan)
}

/// Décrit un réseau : masque, adresse du réseau et de diffusion, première et dernière adresse, nombre d'hôtes, et sous-réseaux si une découpe est demandée.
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
                (tr("Adresse saisie", "Entered address").to_string(), ip(addr)),
                (tr("Réseau", "Network").into(), format!("{}/{prefix}", ip(network))),
                (tr("Masque", "Mask").into(), ip(mask)),
                (tr("Masque inverse (wildcard)", "Inverse mask (wildcard)").into(), ip(!mask)),
                (tr("Adresse de diffusion", "Broadcast address").into(), if prefix >= 31 { tr("— (pas de diffusion sur ce masque)", "— (no broadcast on this mask)").into() } else { ip(broadcast) }),
                (tr("Première adresse utilisable", "First usable address").into(), ip(first)),
                (tr("Dernière adresse utilisable", "Last usable address").into(), ip(last)),
                (tr("Adresses au total", "Total addresses").into(), group(total)),
                (tr("Machines utilisables", "Usable hosts").into(), group(hosts)),
                (tr("Type", "Type").into(), kind_v4(Ipv4Addr::from(addr)).into()),
                (tr("Masque en binaire", "Mask in binary").into(), format!("{:032b}", mask).as_bytes().chunks(8).map(|c| String::from_utf8_lossy(c).into_owned()).collect::<Vec<_>>().join(".")),
            ];
            if prefix == 31 { rows.push((tr("Remarque", "Note").into(), tr("Un /31 relie deux machines sans adresse de réseau ni de diffusion (RFC 3021).", "A /31 links two hosts with no network or broadcast address (RFC 3021).").into())); }
            if prefix == 32 { rows.push((tr("Remarque", "Note").into(), tr("Un /32 désigne une seule machine.", "A /32 designates a single host.").into())); }
            let mut out = Output::table(rows);
            if let Some(sp) = split {
                if sp <= prefix || sp > 32 {
                    return Err(tf!("Pour découper un /{prefix}, choisissez une longueur entre {} et 32.", "To split a /{prefix}, choose a length between {} and 32.", prefix + 1));
                }
                let count = 1u128 << (sp - prefix);
                let size = 1u64 << (32 - sp);
                let mut grid = Grid::new(&[tr("Sous-réseau", "Subnet"), tr("Première adresse", "First address"), tr("Dernière adresse", "Last address"), tr("Diffusion", "Broadcast"), tr("Machines", "Hosts")]);
                for i in 0..count.min(MAX_ROWS) {
                    let n = network + (i as u32).wrapping_mul(size as u32);
                    let b = n | !mask_v4(sp);
                    let (f, l, h) = match sp { 32 => (n, n, 1u64), 31 => (n, b, 2), _ => (n + 1, b - 1, size - 2) };
                    grid.push(vec![format!("{}/{sp}", ip(n)), ip(f), ip(l), if sp >= 31 { "—".into() } else { ip(b) }, h.to_string()]);
                }
                out = out.with_grid(grid);
                out = out.with_text(tf!(
                    "{} sous-réseau(x) de /{sp}, chacun de {} adresses{}.", "{} subnet(s) of /{sp}, each with {} addresses{}.",
                    group(count),
                    group(u128::from(size)),
                    if count > MAX_ROWS { tf!(" (les {MAX_ROWS} premiers sont affichés)", " (the first {MAX_ROWS} are shown)") } else { String::new() }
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
                (tr("Adresse saisie", "Entered address").to_string(), ip(addr)),
                (tr("Préfixe", "Prefix").into(), format!("{}/{prefix}", ip(network))),
                (tr("Première adresse", "First address").into(), ip(network)),
                (tr("Dernière adresse", "Last address").into(), ip(last)),
                (tr("Adresses au total", "Total addresses").into(), match total { Some(t) => group(t), None => "2^128 (toutes)".into() }),
                (tr("Réseaux /64 contenus", "/64 networks contained").into(), if prefix <= 64 { if 64 - prefix >= 64 { tr("2^64 ou plus", "2^64 or more").into() } else { group(1u128 << (64 - prefix)) } } else { tr("— (plus petit qu'un /64)", "— (smaller than a /64)").into() }),
                (tr("Type", "Type").into(), kind_v6(Ipv6Addr::from(addr)).into()),
            ]);
            if let Some(sp) = split {
                if sp <= prefix || sp > 128 {
                    return Err(tf!("Pour découper un /{prefix}, choisissez une longueur entre {} et 128.", "To split a /{prefix}, choose a length between {} and 128.", prefix + 1));
                }
                let diff = sp - prefix;
                let count = if diff >= 127 { u128::MAX } else { 1u128 << diff };
                let mut grid = Grid::new(&[tr("Sous-réseau", "Subnet"), tr("Première adresse", "First address"), tr("Dernière adresse", "Last address")]);
                for i in 0..count.min(MAX_ROWS) {
                    let n = network | (i << (128 - sp));
                    grid.push(vec![format!("{}/{sp}", ip(n)), ip(n), ip(n | !mask_v6(sp))]);
                }
                out = out.with_grid(grid).with_text(tf!(
                    "{} sous-réseau(x) de /{sp}{}.", "{} subnet(s) of /{sp}{}.",
                    if diff >= 127 { tr("un nombre immense de", "an immense number of").to_string() } else { group(count) },
                    if count > MAX_ROWS { tf!(" (les {MAX_ROWS} premiers sont affichés)", " (the first {MAX_ROWS} are shown)") } else { String::new() }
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
    fn the_tool_speaks_english_on_request() {
        multitool_core::with_lang(multitool_core::Lang::En, || {
            let t = table("192.168.1.10/24", None);
            assert_eq!(t["Network"], "192.168.1.0/24");
            assert_eq!(t["Usable hosts"], "254");
            assert_eq!(table("10.0.0.0/8", None)["Usable hosts"], "16,777,214");
            assert!(t["Type"].starts_with("Private"));
            assert!(parse_network("hello").unwrap_err().contains("not a valid IPv4 or IPv6 address"));
            let info = SubnetCalc.info();
            assert_eq!(info.name, "Subnet calculator");
            // La catégorie reste sa clé française (elle classe le menu) ; l'affichage la traduit.
            assert_eq!(multitool_core::category_label(&info.category), "Network");
            assert_eq!(SubnetCalc.fields()[0].label, "Network");
        });
        // La langue d'origine est restaurée.
        assert_eq!(table("192.168.1.10/24", None)["Réseau"], "192.168.1.0/24");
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

    #[test]
    fn vlsm_serves_needs_from_largest_and_aligns_blocks() {
        let net = u32::from(Ipv4Addr::new(192, 168, 1, 0));
        let plan = vlsm(net, 24, &[20, 100, 50, 2]).unwrap();
        let shape: Vec<(u32, u32)> = plan.iter().map(|a| (a.need, a.prefix)).collect();
        assert_eq!(shape, [(100, 25), (50, 26), (20, 27), (2, 30)]);
        assert_eq!(Ipv4Addr::from(plan[1].start).to_string(), "192.168.1.128");
        assert_eq!(Ipv4Addr::from(plan[3].start).to_string(), "192.168.1.224");
        assert!(vlsm(net, 24, &[200, 100]).is_err());
        assert!(vlsm(net, 30, &[100]).is_err());
        assert_eq!(parse_needs("100, 50\n20").unwrap(), [100, 50, 20]);
        assert!(parse_needs("12 abc").is_err());
        assert!(parse_needs("0").is_err());
    }

    #[test]
    fn networks_are_compared() {
        let n = |s: &str| parse_network(s).unwrap();
        assert!(compare(&n("10.0.0.0/8"), &n("10.1.0.0/16")).contains("contenu dans le premier"));
        assert!(compare(&n("10.1.0.0/16"), &n("10.0.0.0/8")).contains("contenu dans le second"));
        assert!(compare(&n("10.0.0.0/24"), &n("10.0.0.5/24")).contains("identiques"));
        assert!(compare(&n("10.0.0.0/24"), &n("192.168.0.0/24")).contains("distincts"));
        assert!(compare(&n("2001:db8::/32"), &n("2001:db8:1::/48")).contains("contenu"));
        assert!(compare(&n("10.0.0.0/24"), &n("2001:db8::/32")).contains("IPv6"));
    }

    #[test]
    fn the_tool_builds_a_vlsm_plan_and_a_comparison() {
        let out = SubnetCalc
            .run(&Input::new().with("network", "192.168.1.0/24").with("vlsm", "100\n50").with("other", "192.168.1.128/25"))
            .unwrap();
        let grid = out.grid.unwrap();
        assert_eq!(grid.rows[0][1], "192.168.1.0/25");
        assert!(out.text.contains("chevauchent") || out.text.contains("contenu"));
        assert!(SubnetCalc.run(&Input::new().with("network", "2001:db8::/32").with("vlsm", "10")).is_err());
    }
}
