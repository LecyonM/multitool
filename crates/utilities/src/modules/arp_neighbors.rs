//! « Voisins réseau (table ARP) » : les machines du réseau local avec lesquelles celle-ci a parlé récemment, avec leur
//! adresse MAC, le fabricant et les anomalies (une même adresse MAC derrière plusieurs adresses IP).
//! Lecture seule de la table du système : rien n'est envoyé. Pour la remplir, lancer d'abord le « Scanner de réseau ».

use std::collections::BTreeMap;
use std::net::Ipv4Addr;

use multitool_core::{Field, Grid, Input, Output, Utility, UtilityError, UtilityInfo};

use super::mac_vendor::{address_kind, normalize, origin, vendor_of};
use super::network_diagnostics::connection_info::default_gateway;
use super::network_tools::arp::read_arp_table;

/// Enregistre l'utilitaire « Voisins réseau » dans le registre.
pub fn register(registry: &mut multitool_core::Registry) {
    registry.register(Box::new(ArpNeighbors));
}

/// Utilitaire sans état : chaque exécution relit la table ARP du système.
pub struct ArpNeighbors;

impl Utility for ArpNeighbors {
    fn info(&self) -> UtilityInfo {
        UtilityInfo::new(
            "arp_neighbors",
            "Voisins réseau (table ARP)",
            "Affiche la table ARP : adresse IP, adresse MAC et fabricant des machines voisines, et signale les adresses MAC en double (usurpation ARP possible).",
            "Réseau",
        ).order(80)
    }

    fn fields(&self) -> Vec<Field> {
        vec![Field::checkbox("randomized", "Signaler les adresses aléatoires (téléphones, machines virtuelles)").default_value(serde_json::json!(true))]
    }

    fn run(&self, input: &Input) -> Result<Output, UtilityError> {
        let entries: Vec<(Ipv4Addr, String)> = read_arp_table().into_iter().collect();
        Ok(analyze(entries, input.bool("randomized")))
    }
}

/// Transforme la table ARP brute (couples IP / MAC) en résultat : tableau trié par adresse IP, avec fabricant, remarques
/// (passerelle, MAC partagée, adresse aléatoire, multicast) et origine probable, plus un récapitulatif chiffré.
/// `flag_random` active le repérage des adresses administrées localement ; une table vide donne un texte d'aide.
/// Fonction pure (hors recherche de la passerelle), donc testable sans réseau.
pub fn analyze(entries: Vec<(Ipv4Addr, String)>, flag_random: bool) -> Output {
    // BTreeMap : tri numérique des adresses IP et, en cas de doublon d'IP, la dernière entrée l'emporte.
    let sorted: BTreeMap<Ipv4Addr, String> = entries.into_iter().collect();
    if sorted.is_empty() {
        return Output::text("La table ARP est vide : aucune machine voisine n'a été contactée récemment. Lancez le « Scanner de réseau » sur votre réseau, puis relancez cet outil.");
    }
    // Regroupement par MAC (en minuscules) pour détecter une même MAC derrière plusieurs IP.
    let mut by_mac: BTreeMap<String, Vec<Ipv4Addr>> = BTreeMap::new();
    for (ip, mac) in &sorted {
        by_mac.entry(mac.to_lowercase()).or_default().push(*ip);
    }
    let mut grid = Grid::new(&["Adresse IP", "Adresse MAC", "Fabricant", "Remarque", "Origine probable"]);
    let gateway = default_gateway();
    let (mut duplicates, mut random) = (0, 0);
    for (ip, mac) in &sorted {
        let bytes = normalize(mac);
        let shared = by_mac.get(&mac.to_lowercase()).map(Vec::len).unwrap_or(1);
        let mut notes: Vec<String> = Vec::new();
        if shared > 1 {
            duplicates += 1;
            let others: Vec<String> = by_mac[&mac.to_lowercase()].iter().filter(|o| *o != ip).map(ToString::to_string).collect();
            notes.push(format!("Même MAC que {}", others.join(", ")));
        }
        if Some(*ip) == gateway {
            notes.insert(0, "Passerelle (votre box ou routeur)".into());
        }
        if let Some(b) = &bytes {
            // Premier octet de la MAC : bit 1 (0x02) = adresse administrée localement (aléatoire ou virtuelle),
            // bit 0 (0x01) = adresse de groupe (multicast / broadcast), à ne pas confondre avec une MAC aléatoire.
            if flag_random && b[0] & 2 != 0 && b[0] & 1 == 0 {
                random += 1;
                notes.push("Adresse aléatoire ou virtuelle".into());
            }
            if b[0] & 1 != 0 {
                notes.push(address_kind(b[0]).split(',').next().unwrap_or("").to_string());
            }
        }
        grid.push(vec![
            ip.to_string(),
            mac.to_lowercase(),
            vendor_of(mac).map(String::from).unwrap_or_else(|| "— (inconnu)".into()),
            if notes.is_empty() { "—".into() } else { notes.join(" ; ") },
            bytes.as_deref().map_or("—", origin).into(),
        ]);
    }
    let mut out = Output::table(vec![
        ("Voisins connus", sorted.len().to_string()),
        ("Adresses MAC en double", by_mac.values().filter(|v| v.len() > 1).count().to_string()),
        ("Adresses aléatoires ou virtuelles", random.to_string()),
    ])
    .with_grid(grid);
    let mut notes = Vec::new();
    if duplicates > 0 {
        notes.push("Une même adresse MAC derrière plusieurs adresses IP est normale pour un routeur ou une machine à plusieurs adresses, mais c'est aussi la signature d'une usurpation ARP (attaque « homme du milieu ») : vérifiez qu'il s'agit bien d'un équipement connu.");
    }
    notes.push("La table ne contient que les machines contactées récemment ; elle est vidée par le système au bout de quelques minutes.");
    out = out.with_text(notes.join("\n"));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> Ipv4Addr {
        s.parse().unwrap()
    }

    #[test]
    fn neighbors_are_sorted_and_enriched() {
        let out = analyze(vec![(ip("192.168.1.20"), "50:A6:D8:00:00:01".into()), (ip("192.168.1.3"), "00:00:00:00:00:09".into())], true);
        let g = out.grid.unwrap();
        assert_eq!(g.rows[0][0], "192.168.1.3");
        assert_eq!(g.rows[1][2], "Apple, Inc.");
        assert_eq!(g.rows[1][1], "50:a6:d8:00:00:01");
        assert_eq!(out.table[1].value, "0");
    }

    #[test]
    fn duplicate_mac_is_reported() {
        let out = analyze(vec![(ip("10.0.0.1"), "AA:BB:CC:00:00:01".into()), (ip("10.0.0.7"), "aa:bb:cc:00:00:01".into()), (ip("10.0.0.9"), "AA:BB:CC:00:00:02".into())], false);
        let g = out.grid.unwrap();
        assert!(g.rows[0][3].contains("Même MAC que 10.0.0.7"));
        assert!(g.rows[1][3].contains("10.0.0.1"));
        assert_eq!(g.rows[2][3], "—");
        assert_eq!(out.table[1].value, "1");
        assert!(out.text.contains("usurpation"));
    }

    #[test]
    fn random_addresses_are_flagged_only_when_asked() {
        let entries = vec![(ip("10.0.0.5"), "12:34:56:00:00:01".into())];
        assert!(analyze(entries.clone(), true).grid.unwrap().rows[0][3].contains("aléatoire"));
        assert_eq!(analyze(entries, false).grid.unwrap().rows[0][3], "—");
    }

    #[test]
    fn empty_table_explains_what_to_do() {
        assert!(analyze(vec![], true).text.contains("Scanner de réseau"));
    }
}
