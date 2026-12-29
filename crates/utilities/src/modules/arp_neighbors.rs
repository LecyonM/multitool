//! « Voisins réseau (table ARP) » : les machines du réseau local avec lesquelles celle-ci a parlé récemment, avec leur
//! adresse MAC, le fabricant et les anomalies (une même adresse MAC derrière plusieurs adresses IP).
//! Lecture seule de la table du système : rien n'est envoyé. Pour la remplir, lancer d'abord le « Scanner de réseau ».

use std::collections::BTreeMap;
use std::net::Ipv4Addr;

use multitool_core::i18n::tr;
use multitool_core::tf;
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
            tr("Voisins réseau (table ARP)", "Network neighbors (ARP table)"),
            tr("Affiche la table ARP : adresse IP, adresse MAC et fabricant des machines voisines, et signale les adresses MAC en double (usurpation ARP possible).", "Shows the ARP table: IP address, MAC address and manufacturer of neighboring machines, and flags duplicate MAC addresses (possible ARP spoofing)."),
            "Réseau",
        ).watchable().order(80)
    }

    fn fields(&self) -> Vec<Field> {
        vec![
            Field::checkbox("randomized", tr("Signaler les adresses aléatoires (téléphones, machines virtuelles)", "Flag random addresses (phones, virtual machines)")).default_value(serde_json::json!(true)),
            Field::textarea("known", tr("Appareils connus : une adresse MAC par ligne, suivie d'un nom", "Known devices: one MAC address per line, followed by a name"))
                .placeholder(tr("70:fc:8f:12:34:56 Ma box\n50:a6:d8:00:00:01 Portable de Léa", "70:fc:8f:12:34:56 My router\n50:a6:d8:00:00:01 Lea's laptop"))
                .optional(),
        ]
    }

    fn run(&self, input: &Input) -> Result<Output, UtilityError> {
        let entries: Vec<(Ipv4Addr, String)> = read_arp_table().into_iter().collect();
        let known = parse_known(&input.string("known"))?;
        Ok(analyze(entries, input.bool("randomized"), &known))
    }
}

/// Appareils autorisés : adresse MAC (6 octets) → nom donné par l'utilisateur.
pub type Known = BTreeMap<Vec<u8>, String>;

/// Lit la liste « adresse MAC [nom] » (une par ligne ; `#` commence un commentaire). Une ligne illisible est refusée
/// en la citant, plutôt qu'ignorée : sinon un appareil mal saisi serait signalé « inconnu » sans explication.
pub fn parse_known(text: &str) -> Result<Known, UtilityError> {
    let mut known = Known::new();
    for (number, line) in text.lines().enumerate() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let (mac, name) = line.split_once(char::is_whitespace).map_or((line, ""), |(m, n)| (m, n.trim()));
        match normalize(mac) {
            Some(bytes) if bytes.len() == 6 => {
                known.insert(bytes, if name.is_empty() { tr("Appareil connu", "Known device").into() } else { name.to_string() });
            }
            _ => return Err(UtilityError::InvalidInput(tf!("Ligne {} : « {mac} » n'est pas une adresse MAC complète (6 octets, ex. 70:fc:8f:12:34:56).", "Line {}: “{mac}” is not a complete MAC address (6 bytes, e.g. 70:fc:8f:12:34:56).", number + 1))),
        }
    }
    Ok(known)
}

/// Transforme la table ARP brute (couples IP / MAC) en résultat : tableau trié par adresse IP, avec fabricant, remarques
/// (passerelle, MAC partagée, adresse aléatoire, multicast) et origine probable, plus un récapitulatif chiffré.
/// `flag_random` active le repérage des adresses administrées localement ; `known` (si non vide) fait signaler les voisins
/// absents de la liste ; une table vide donne un texte d'aide.
/// Fonction pure (hors recherche de la passerelle), donc testable sans réseau.
pub fn analyze(entries: Vec<(Ipv4Addr, String)>, flag_random: bool, known: &Known) -> Output {
    analyze_with(entries, flag_random, known, default_gateway())
}

/// Comme [`analyze`], avec la passerelle fournie (testable sans réseau).
fn analyze_with(entries: Vec<(Ipv4Addr, String)>, flag_random: bool, known: &Known, gateway: Option<Ipv4Addr>) -> Output {
    // BTreeMap : tri numérique des adresses IP et, en cas de doublon d'IP, la dernière entrée l'emporte.
    let sorted: BTreeMap<Ipv4Addr, String> = entries.into_iter().collect();
    if sorted.is_empty() {
        return Output::text(tr("La table ARP est vide : aucune machine voisine n'a été contactée récemment. Lancez le « Scanner de réseau » sur votre réseau, puis relancez cet outil.", "The ARP table is empty: no neighboring machine has been contacted recently. Run the “Network scanner” on your network, then run this tool again."));
    }
    // Regroupement par MAC (en minuscules) pour détecter une même MAC derrière plusieurs IP.
    let mut by_mac: BTreeMap<String, Vec<Ipv4Addr>> = BTreeMap::new();
    for (ip, mac) in &sorted {
        by_mac.entry(mac.to_lowercase()).or_default().push(*ip);
    }
    let mut columns = vec![tr("Adresse IP", "IP address"), tr("Adresse MAC", "MAC address"), tr("Fabricant", "Manufacturer"), tr("Remarque", "Note"), tr("Origine probable", "Probable origin")];
    let checking = !known.is_empty();
    if checking {
        columns.insert(1, tr("Appareil", "Device"));
    }
    let mut grid = Grid::new(&columns);
    let (mut duplicates, mut random, mut unknown, mut gateway_shared) = (0, 0, 0, false);
    let seen: Vec<Vec<u8>> = sorted.values().filter_map(|m| normalize(m)).collect();
    for (ip, mac) in &sorted {
        let bytes = normalize(mac);
        let shared = by_mac.get(&mac.to_lowercase()).map(Vec::len).unwrap_or(1);
        let mut notes: Vec<String> = Vec::new();
        if shared > 1 {
            duplicates += 1;
            let others: Vec<String> = by_mac[&mac.to_lowercase()].iter().filter(|o| *o != ip).map(ToString::to_string).collect();
            notes.push(tf!("Même MAC que {}", "Same MAC as {}", others.join(", ")));
        }
        if Some(*ip) == gateway {
            notes.insert(0, tr("Passerelle (votre box ou routeur)", "Gateway (your router)").into());
            if shared > 1 {
                gateway_shared = true;
                notes.insert(1, tr("ATTENTION : la passerelle partage son adresse MAC", "WARNING: the gateway shares its MAC address").into());
            }
        }
        if let Some(b) = &bytes {
            // Premier octet de la MAC : bit 1 (0x02) = adresse administrée localement (aléatoire ou virtuelle),
            // bit 0 (0x01) = adresse de groupe (multicast / broadcast), à ne pas confondre avec une MAC aléatoire.
            if flag_random && b[0] & 2 != 0 && b[0] & 1 == 0 {
                random += 1;
                notes.push(tr("Adresse aléatoire ou virtuelle", "Random or virtual address").into());
            }
            if b[0] & 1 != 0 {
                notes.push(address_kind(b[0]).split(',').next().unwrap_or("").to_string());
            }
        }
        let device = match bytes.as_ref().and_then(|b| known.get(b)) {
            Some(name) => name.clone(),
            None if checking && bytes.as_ref().is_some_and(|b| b[0] & 1 == 0) => {
                unknown += 1;
                notes.push(tr("Appareil inconnu : absent de votre liste", "Unknown device: not in your list").into());
                tr("INCONNU", "UNKNOWN").to_string()
            }
            None => "—".to_string(),
        };
        let mut cells = vec![
            ip.to_string(),
            mac.to_lowercase(),
            vendor_of(mac).map(String::from).unwrap_or_else(|| tr("— (inconnu)", "— (unknown)").into()),
            if notes.is_empty() { "—".into() } else { notes.join(tr(" ; ", "; ")) },
            bytes.as_deref().map_or("—", origin).into(),
        ];
        if checking {
            cells.insert(1, device);
        }
        grid.push(cells);
    }
    let mut summary = vec![
        (tr("Voisins connus", "Known neighbors"), sorted.len().to_string()),
        (tr("Adresses MAC en double", "Duplicate MAC addresses"), by_mac.values().filter(|v| v.len() > 1).count().to_string()),
        (tr("Adresses aléatoires ou virtuelles", "Random or virtual addresses"), random.to_string()),
    ];
    if checking {
        summary.push((tr("Appareils inconnus", "Unknown devices"), unknown.to_string()));
        let absent = known.keys().filter(|k| !seen.contains(k)).count();
        summary.push((tr("Appareils de votre liste absents de la table", "Devices in your list missing from the table"), absent.to_string()));
    }
    let mut out = Output::table(summary).with_grid(grid);
    let mut notes = Vec::new();
    if gateway_shared {
        notes.push(tr("ATTENTION : l'adresse MAC de votre passerelle est aussi celle d'une autre adresse IP. C'est parfois normal (box à plusieurs adresses), mais c'est aussi le signe d'une usurpation ARP : un appareil se ferait passer pour votre box pour lire votre trafic.", "WARNING: the MAC address of your gateway is also that of another IP address. This is sometimes normal (router with several addresses), but it is also a sign of ARP spoofing: a device would be posing as your router to read your traffic."));
    }
    if unknown > 0 {
        notes.push(tr("Les « appareils inconnus » sont ceux dont l'adresse MAC n'est pas dans votre liste : un voisin inconnu n'est pas forcément un intrus (téléphone d'invité, objet connecté), mais vérifiez-le. Les adresses de groupe (multicast) ne sont jamais comptées.", "“Unknown devices” are those whose MAC address is not in your list: an unknown neighbor is not necessarily an intruder (guest phone, connected object), but check it. Group addresses (multicast) are never counted."));
    }
    if duplicates > 0 {
        notes.push(tr("Une même adresse MAC derrière plusieurs adresses IP est normale pour un routeur ou une machine à plusieurs adresses, mais c'est aussi la signature d'une usurpation ARP (attaque « homme du milieu ») : vérifiez qu'il s'agit bien d'un équipement connu.", "The same MAC address behind several IP addresses is normal for a router or a machine with several addresses, but it is also the signature of ARP spoofing (“man-in-the-middle” attack): check that it is a device you know."));
    }
    notes.push(tr("La table ne contient que les machines contactées récemment ; elle est vidée par le système au bout de quelques minutes.", "The table only contains machines contacted recently; the system empties it after a few minutes."));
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
        let out = analyze(vec![(ip("192.168.1.20"), "50:A6:D8:00:00:01".into()), (ip("192.168.1.3"), "00:00:00:00:00:09".into())], true, &Known::new());
        let g = out.grid.unwrap();
        assert_eq!(g.rows[0][0], "192.168.1.3");
        assert_eq!(g.rows[1][2], "Apple, Inc.");
        assert_eq!(g.rows[1][1], "50:a6:d8:00:00:01");
        assert_eq!(out.table[1].value, "0");
    }

    #[test]
    fn duplicate_mac_is_reported() {
        let out = analyze(vec![(ip("10.0.0.1"), "AA:BB:CC:00:00:01".into()), (ip("10.0.0.7"), "aa:bb:cc:00:00:01".into()), (ip("10.0.0.9"), "AA:BB:CC:00:00:02".into())], false, &Known::new());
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
        assert!(analyze(entries.clone(), true, &Known::new()).grid.unwrap().rows[0][3].contains("aléatoire"));
        assert_eq!(analyze(entries, false, &Known::new()).grid.unwrap().rows[0][3], "—");
    }

    #[test]
    fn empty_table_explains_what_to_do() {
        assert!(analyze(vec![], true, &Known::new()).text.contains("Scanner de réseau"));
    }

    #[test]
    fn known_devices_are_named_and_strangers_are_flagged() {
        let known = parse_known("# ma liste\n50:A6:D8:00:00:01  Portable de Léa\n02-00-00-00-00-aa\n").unwrap();
        assert_eq!(known.len(), 2);
        let out = analyze(
            vec![(ip("10.9.9.2"), "50:a6:d8:00:00:01".into()), (ip("10.9.9.3"), "aa:bb:cc:00:00:09".into()), (ip("10.9.9.4"), "02:00:00:00:00:aa".into()), (ip("10.9.9.5"), "01:00:5e:00:00:fb".into())],
            false,
            &known,
        );
        let g = out.grid.unwrap();
        assert_eq!(g.columns[1], "Appareil");
        assert_eq!(g.rows[0][1], "Portable de Léa");
        assert_eq!(g.rows[1][1], "INCONNU");
        assert!(g.rows[1][4].contains("Appareil inconnu"));
        assert_eq!(g.rows[2][1], "Appareil connu", "une ligne sans nom reçoit un nom par défaut");
        assert_eq!(g.rows[3][1], "—", "le multicast n'est jamais un appareil inconnu");
        let value = |label: &str| out.table.iter().find(|e| e.label == label).unwrap().value.clone();
        assert_eq!(value("Appareils inconnus"), "1");
        assert_eq!(value("Appareils de votre liste absents de la table"), "0");
        assert!(out.text.contains("appareils inconnus"));
        // Sans liste : ni colonne ni compteur.
        let plain = analyze(vec![(ip("10.9.9.3"), "aa:bb:cc:00:00:09".into())], false, &Known::new());
        assert_eq!(plain.grid.unwrap().columns.len(), 5);
        assert!(plain.table.iter().all(|e| e.label != "Appareils inconnus"));
    }

    #[test]
    fn the_list_of_known_devices_is_validated_line_by_line() {
        assert!(parse_known("").unwrap().is_empty());
        assert_eq!(parse_known("aabbccddeeff").unwrap().len(), 1);
        for bad in ["pas-une-mac", "aa:bb:cc", "aa:bb:cc:dd:ee:ff:00", "ok\naa:bb:cc:dd:ee:gg Nom"] {
            let error = parse_known(bad).unwrap_err().to_string();
            assert!(error.contains("n'est pas une adresse MAC complète"), "{bad}: {error}");
        }
        assert!(parse_known("aa:bb:cc:dd:ee:ff Nom\nxx").unwrap_err().to_string().contains("Ligne 2"));
    }

    #[test]
    fn a_gateway_sharing_its_mac_raises_an_alert() {
        let entries = vec![(ip("10.9.9.1"), "aa:bb:cc:00:00:01".into()), (ip("10.9.9.50"), "AA:BB:CC:00:00:01".into()), (ip("10.9.9.60"), "aa:bb:cc:00:00:02".into())];
        let out = analyze_with(entries.clone(), false, &Known::new(), Some(ip("10.9.9.1")));
        let g = out.grid.unwrap();
        assert!(g.rows[0][3].starts_with("Passerelle") && g.rows[0][3].contains("ATTENTION : la passerelle partage"));
        assert!(!g.rows[1][3].contains("ATTENTION"));
        assert!(out.text.contains("usurpation ARP : un appareil se ferait passer pour votre box"));
        let calm = analyze_with(entries, false, &Known::new(), Some(ip("10.9.9.60")));
        assert!(!calm.text.contains("votre passerelle est aussi"));
    }
}
