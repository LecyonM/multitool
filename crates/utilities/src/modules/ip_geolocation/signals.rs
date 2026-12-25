//! Indices complémentaires sur une adresse IP, tous sans clé ni compte :
//! - **type de réseau** : hébergeur / cloud ou service VPN connu, d'après le NOM du réseau (hors ligne, indication et non preuve) ;
//! - **sortie Tor** : liste officielle des sorties du réseau Tor (`check.torproject.org`) ;
//! - **réputation** : listes noires DNS (Spamhaus ZEN, SpamCop, DroneBL) interrogées avec le DNS de la machine ;
//! - **deuxième source de position** : `ipinfo.io`, comparée à la première (même pays ? même réseau ? écart en km).
//!
//! Chaque contrôle peut échouer sans faire échouer les autres : la ligne dit alors « indisponible » et pourquoi.

use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use multitool_core::i18n::tr;
use multitool_core::tf;
use serde_json::Value;

use super::super::dns_lookup;
use super::Geo;

const TOR_LIST: &str = "https://check.torproject.org/torbulkexitlist";
const SECOND_SOURCE: &str = "https://ipinfo.io";

// ---------- type de réseau ----------

/// Ce que le nom du réseau laisse penser.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetworkKind {
    /// Service de VPN ou de proxy connu (nom du service).
    Vpn(&'static str),
    /// Hébergeur, cloud ou centre de données (mot ou nom repéré).
    Hosting(&'static str),
    /// Rien de tel dans le nom : probablement un fournisseur d'accès grand public, une entreprise ou un opérateur mobile.
    Unknown,
}

const VPN_NAMES: &[&str] = &[
    "nordvpn", "mullvad", "protonvpn", "proton ag", "expressvpn", "surfshark", "private internet access", "cyberghost", "ipvanish", "windscribe",
    "tunnelbear", "hide.me", "perfect privacy", "airvpn", "ivpn", "purevpn", "hotspot shield", "vyprvpn", "torguard", "privatevpn",
];
const VPN_WORDS: &[&str] = &["vpn", "proxy", "proxies", "anonymizer"];
const HOSTING_NAMES: &[&str] = &[
    "amazon", "aws", "google cloud", "google llc", "microsoft corporation", "digitalocean", "ovh", "hetzner", "linode", "akamai", "vultr", "choopa",
    "scaleway", "online s.a.s", "contabo", "leaseweb", "oracle", "alibaba", "tencent", "cloudflare", "fastly", "ionos", "hostinger", "godaddy",
    "rackspace", "quadranet", "psychz", "serverius", "m247", "datacamp", "cdn77", "gcore", "oneprovider", "hostwinds", "kamatera", "upcloud",
    "zenlayer", "colocrossing", "constant company", "packet host", "equinix", "internap", "softlayer", "ibm cloud",
];
const HOSTING_WORDS: &[&str] = &["hosting", "datacenter", "datacentre", "colocation", "vps", "dedicated", "servers", "cloud", "hébergement", "hebergement"];

/// Vrai si `needle` figure dans `haystack` comme mot entier (ou suite de mots entiers) : « ovh » dans « OVH SAS », pas dans « novhost ».
fn has_term(haystack: &str, needle: &str) -> bool {
    let mut from = 0;
    while let Some(found) = haystack[from..].find(needle) {
        let start = from + found;
        let end = start + needle.len();
        let before = haystack[..start].chars().next_back();
        let after = haystack[end..].chars().next();
        let boundary = |c: Option<char>| c.is_none_or(|c| !c.is_alphanumeric());
        if boundary(before) && boundary(after) {
            return true;
        }
        from = end;
    }
    false
}

/// Type de réseau d'après les noms que le service de position donne (fournisseur, organisation, domaine).
pub fn network_kind(isp: &str, org: &str, domain: &str) -> NetworkKind {
    let text = format!("{isp} {org} {domain}").to_lowercase();
    if let Some(name) = VPN_NAMES.iter().chain(VPN_WORDS).find(|n| has_term(&text, n)) {
        return NetworkKind::Vpn(name);
    }
    if let Some(name) = HOSTING_NAMES.iter().chain(HOSTING_WORDS).find(|n| has_term(&text, n)) {
        return NetworkKind::Hosting(name);
    }
    NetworkKind::Unknown
}

/// Phrase pour le tableau.
pub fn network_kind_text(kind: &NetworkKind) -> String {
    match kind {
        NetworkKind::Vpn(name) => tf!("Service VPN ou proxy probable (le nom du réseau contient « {name} ») : l'adresse est celle d'un serveur, pas d'une personne", "Probable VPN or proxy service (the network name contains “{name}”): the address belongs to a server, not a person"),
        NetworkKind::Hosting(name) => tf!("Hébergeur, cloud ou centre de données probable (« {name} ») : adresse de serveur, trafic de VPN, de proxy ou de robot possible", "Probable hosting, cloud or data-centre provider (“{name}”): server address, VPN, proxy or bot traffic possible"),
        NetworkKind::Unknown => tr("Rien d'un hébergeur ni d'un VPN dans le nom du réseau : plutôt un fournisseur d'accès, une entreprise ou un opérateur mobile", "Nothing of a host or a VPN in the network name: more likely an internet provider, a company or a mobile operator").into(),
    }
}

// ---------- Tor ----------

/// Adresses de la liste officielle des sorties Tor (une par ligne ; lignes vides ou illisibles ignorées).
pub fn parse_tor_list(text: &str) -> HashSet<IpAddr> {
    text.lines().filter_map(|line| line.trim().parse::<IpAddr>().ok()).collect()
}

fn get(url: &str, timeout: Duration) -> Result<String, String> {
    let config = ureq::Agent::config_builder().user_agent("Multitool (analyse d'adresse IP)").http_status_as_error(false).timeout_global(Some(timeout)).build();
    let mut response = ureq::Agent::new_with_config(config).get(url).call().map_err(|e| match e {
        ureq::Error::HostNotFound => tr("service introuvable (pas de connexion internet ?)", "service not found (no internet connection?)").to_string(),
        ureq::Error::Timeout(_) => tr("délai dépassé", "timed out").to_string(),
        other => tf!("requête impossible : {other}", "request impossible: {other}"),
    })?;
    let status = response.status().as_u16();
    if status == 429 {
        return Err(tr("trop de demandes, réessayez dans quelques minutes", "too many requests, try again in a few minutes").into());
    }
    if status != 200 {
        return Err(tf!("erreur du service (code {status})", "service error (code {status})"));
    }
    response.body_mut().read_to_string().map_err(|e| tf!("lecture impossible : {e}", "cannot read: {e}"))
}

/// Dit si l'adresse est une sortie Tor connue, d'après la liste officielle.
pub fn tor_exit(ip: IpAddr) -> Result<bool, String> {
    let url = std::env::var("MULTITOOL_TOR_URL").unwrap_or_else(|_| TOR_LIST.to_string());
    let list = parse_tor_list(&get(&url, Duration::from_secs(10))?);
    if list.is_empty() {
        return Err(tr("liste vide ou illisible", "empty or unreadable list").into());
    }
    Ok(list.contains(&ip))
}

// ---------- listes noires DNS ----------

/// Liste noire DNS : zone interrogée et ce qu'elle recense.
pub const BLOCKLISTS: &[(&str, &str)] = &[
    ("zen.spamhaus.org", "Spamhaus ZEN"),
    ("bl.spamcop.net", "SpamCop"),
    ("dnsbl.dronebl.org", "DroneBL"),
];

/// Nom à interroger pour une adresse dans une zone : octets IPv4 à l'envers, ou chiffres hexadécimaux à l'envers pour l'IPv6.
pub fn blocklist_name(ip: IpAddr, zone: &str) -> String {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            format!("{}.{}.{}.{}.{zone}", o[3], o[2], o[1], o[0])
        }
        IpAddr::V6(v6) => {
            let nibbles: String = v6.octets().iter().flat_map(|b| [b >> 4, b & 15]).rev().map(|n| format!("{n:x}.")).collect();
            format!("{nibbles}{zone}")
        }
    }
}

/// Réponse d'une liste noire.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Listing {
    /// Adresse absente de la liste.
    Clean,
    /// Listée : explication et gravité (`true` = signe de machine piratée, de proxy ouvert ou de spam ; `false` = simple information).
    Listed { meaning: String, bad: bool },
    /// Pas de réponse exploitable (pourquoi).
    Unknown(String),
}

/// Sens du code de réponse (`127.0.0.x`) d'une liste noire.
pub fn explain_code(zone: &str, code: &str) -> (String, bool) {
    let last: u32 = code.rsplit('.').next().and_then(|n| n.parse().ok()).unwrap_or(0);
    match zone {
        "zen.spamhaus.org" => match last {
            2 | 3 => (tr("source de spam (SBL)", "spam source (SBL)").into(), true),
            4..=7 => (tr("machine piratée ou infectée (XBL)", "hijacked or infected machine (XBL)").into(), true),
            9 => (tr("réseau détourné (DROP)", "hijacked network (DROP)").into(), true),
            10 | 11 => (tr("plage d'adresses d'abonnés grand public (PBL) : normal pour une box, sans gravité", "range of consumer subscriber addresses (PBL): normal for a home router, harmless").into(), false),
            _ => (tf!("listée (code {code})", "listed (code {code})"), true),
        },
        "dnsbl.dronebl.org" => match last {
            8..=11 | 14 => (tr("proxy ouvert", "open proxy").into(), true),
            _ => (tf!("machine infectée ou source d'attaques (code {code})", "infected machine or source of attacks (code {code})"), true),
        },
        "bl.spamcop.net" => (tr("source de spam signalée", "reported spam source").into(), true),
        _ => (tf!("listée (code {code})", "listed (code {code})"), true),
    }
}

/// Interroge une liste noire avec le serveur DNS donné (`NXDOMAIN` = adresse absente de la liste).
pub fn check_blocklist(server: SocketAddr, ip: IpAddr, zone: &str, timeout: Duration) -> Listing {
    match dns_lookup::exchange(server, &blocklist_name(ip, zone), 1, timeout) {
        Err(e) => Listing::Unknown(e),
        Ok((response, _)) => match response.rcode {
            3 => Listing::Clean,
            0 => {
                let codes: Vec<String> = response.records.iter().filter(|r| r.kind == 1).map(|r| r.value.clone()).collect();
                if codes.is_empty() {
                    return Listing::Clean;
                }
                // Spamhaus refuse les résolveurs publics et les volumes élevés avec 127.255.255.x : ce n'est pas une inscription.
                if codes.iter().all(|c| c.starts_with("127.255.255.")) {
                    return Listing::Unknown(tr("liste interrogée par un résolveur refusé ou trop sollicité : réponse sans valeur", "list queried through a refused or overloaded resolver: answer is worthless").into());
                }
                let mut meanings: Vec<(String, bool)> = codes.iter().filter(|c| !c.starts_with("127.255.255.")).map(|c| explain_code(zone, c)).collect();
                meanings.sort();
                meanings.dedup();
                let bad = meanings.iter().any(|(_, bad)| *bad);
                Listing::Listed { meaning: meanings.into_iter().map(|(m, _)| m).collect::<Vec<_>>().join(tr(" ; ", "; ")), bad }
            }
            other => Listing::Unknown(tf!("le serveur DNS a répondu par une erreur (code {other})", "the DNS server answered with an error (code {other})")),
        },
    }
}

/// Interroge toutes les listes (en parallèle) ; renvoie le nom de chaque liste et sa réponse.
pub fn check_blocklists(server: SocketAddr, ip: IpAddr) -> Vec<(&'static str, Listing)> {
    std::thread::scope(|scope| {
        let handles: Vec<_> = BLOCKLISTS.iter().map(|(zone, name)| (*name, scope.spawn(move || check_blocklist(server, ip, zone, Duration::from_secs(4))))).collect();
        handles
            .into_iter()
            .map(|(name, handle)| (name, handle.join().unwrap_or_else(|_| Listing::Unknown(tr("contrôle interrompu", "check interrupted").into()))))
            .collect()
    })
}

/// Serveur DNS utilisé pour les listes noires : celui de la machine (`MULTITOOL_DNSBL_SERVER` le remplace pour les essais).
pub fn blocklist_server() -> SocketAddr {
    std::env::var("MULTITOOL_DNSBL_SERVER").ok().and_then(|text| dns_lookup::parse_dns_server(&text)).unwrap_or_else(dns_lookup::default_server)
}

// ---------- deuxième source de position ----------

/// Position donnée par la deuxième source (`ipinfo.io`).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Second {
    pub country_code: String,
    pub region: String,
    pub city: String,
    pub asn: Option<u64>,
    pub org: String,
    pub latitude: Option<f64>,
    pub longitude: Option<f64>,
    pub anycast: bool,
}

/// Lit la réponse d'ipinfo.io (`{"country":"US","loc":"37.4,-122.0","org":"AS15169 Google LLC",…}`).
pub fn parse_second(text: &str) -> Result<Second, String> {
    let v: Value = serde_json::from_str(text).map_err(|_| tr("réponse illisible", "unreadable answer").to_string())?;
    if let Some(error) = v.get("error") {
        let message = error.get("message").and_then(Value::as_str).or_else(|| error.as_str()).unwrap_or(tr("refusée", "refused"));
        return Err(tf!("adresse refusée : {message}", "address refused: {message}"));
    }
    if v.get("ip").and_then(Value::as_str).is_none() {
        return Err(tr("réponse sans adresse", "answer without an address").into());
    }
    let s = |key: &str| v.get(key).and_then(Value::as_str).unwrap_or("").to_string();
    let org = s("org");
    let asn = org.strip_prefix("AS").and_then(|rest| rest.split_whitespace().next()).and_then(|n| n.parse().ok());
    let name = if asn.is_some() { org.split_once(' ').map_or("", |(_, name)| name).to_string() } else { org };
    let (latitude, longitude) = match s("loc").split_once(',') {
        Some((lat, lon)) => (lat.trim().parse().ok(), lon.trim().parse().ok()),
        None => (None, None),
    };
    Ok(Second {
        country_code: s("country"),
        region: s("region"),
        city: s("city"),
        asn,
        org: name,
        latitude,
        longitude,
        anycast: v.get("anycast").and_then(Value::as_bool).unwrap_or(false),
    })
}

/// Interroge la deuxième source pour une adresse (ou pour celle de cette connexion).
pub fn fetch_second(ip: Option<&str>) -> Result<Second, String> {
    let base = std::env::var("MULTITOOL_GEO2_URL").unwrap_or_else(|_| SECOND_SOURCE.to_string());
    let base = base.trim_end_matches('/');
    let url = match ip {
        Some(ip) => format!("{base}/{ip}/json"),
        None => format!("{base}/json"),
    };
    parse_second(&get(&url, Duration::from_secs(10))?)
}

/// Distance entre deux points de la Terre, en kilomètres (formule de haversine).
pub fn distance_km(lat1: f64, lon1: f64, lat2: f64, lon2: f64) -> f64 {
    let (p1, p2) = (lat1.to_radians(), lat2.to_radians());
    let dp = p2 - p1;
    let dl = (lon2 - lon1).to_radians();
    let a = (dp / 2.0).sin().powi(2) + p1.cos() * p2.cos() * (dl / 2.0).sin().powi(2);
    2.0 * 6371.0 * a.sqrt().asin()
}

/// Les deux sources sont-elles d'accord ? Phrase pour le tableau, et `true` si tout concorde.
pub fn compare(first: &Geo, second: &Second) -> (String, bool) {
    let mut notes = Vec::new();
    let mut agree = true;
    if !first.code.is_empty() && !second.country_code.is_empty() {
        if first.code.eq_ignore_ascii_case(&second.country_code) {
            notes.push(tf!("même pays ({})", "same country ({})", first.code));
        } else {
            agree = false;
            notes.push(tf!("pays différents ({} d'un côté, {} de l'autre)", "different countries ({} on one side, {} on the other)", first.code, second.country_code));
        }
    }
    if let (Some(a), Some(b), Some(c), Some(d)) = (first.latitude, first.longitude, second.latitude, second.longitude) {
        let km = distance_km(a, b, c, d);
        if km < 50.0 {
            notes.push(tf!("positions à {km:.0} km l'une de l'autre", "positions {km:.0} km apart"));
        } else if first.code.eq_ignore_ascii_case(&second.country_code) {
            notes.push(tf!("positions à {km:.0} km l'une de l'autre (même pays, villes différentes)", "positions {km:.0} km apart (same country, different cities)"));
        } else {
            notes.push(tf!("positions à {km:.0} km l'une de l'autre", "positions {km:.0} km apart"));
        }
    }
    if let (Some(a), Some(b)) = (first.asn.filter(|a| *a > 0), second.asn) {
        if a == b {
            notes.push(tf!("même réseau (AS{a})", "same network (AS{a})"));
        } else {
            agree = false;
            notes.push(tf!("réseaux différents (AS{a} et AS{b})", "different networks (AS{a} and AS{b})"));
        }
    }
    if notes.is_empty() {
        return (tr("pas assez d'éléments pour comparer", "not enough elements to compare").into(), true);
    }
    (tf!("{} : {}", "{}: {}", if agree { tr("sources d'accord", "sources agree") } else { tr("sources en désaccord", "sources disagree") }, notes.join(", ")), agree)
}

// ---------- analyse approfondie ----------

/// Résultats des contrôles qui contactent des services (chacun peut avoir échoué).
pub struct Deep {
    pub tor: Result<bool, String>,
    pub lists: Vec<(&'static str, Listing)>,
    pub second: Result<Second, String>,
}

impl Deep {
    /// Lance les trois contrôles en parallèle pour l'adresse localisée.
    pub fn gather(geo: &Geo) -> Deep {
        let ip = geo.ip.parse::<IpAddr>().ok();
        std::thread::scope(|scope| {
            let tor = scope.spawn(|| ip.ok_or_else(|| tr("adresse illisible", "unreadable address").to_string()).and_then(tor_exit));
            let lists = scope.spawn(|| ip.map(|ip| check_blocklists(blocklist_server(), ip)).unwrap_or_default());
            let second = scope.spawn(|| fetch_second(Some(&geo.ip)));
            Deep {
                tor: tor.join().unwrap_or_else(|_| Err(tr("contrôle interrompu", "check interrupted").into())),
                lists: lists.join().unwrap_or_default(),
                second: second.join().unwrap_or_else(|_| Err(tr("contrôle interrompu", "check interrupted").into())),
            }
        })
    }
}

/// Signes d'anonymisation ou de mauvaise réputation relevés, et nombre de contrôles qui n'ont pas pu avoir lieu.
pub fn indices(kind: &NetworkKind, deep: &Deep, first: &Geo) -> (Vec<String>, usize) {
    let mut flags = Vec::new();
    let mut unavailable = 0;
    match &deep.tor {
        Ok(true) => flags.push(tr("sortie du réseau Tor", "Tor network exit").to_string()),
        Ok(false) => {}
        Err(_) => unavailable += 1,
    }
    match kind {
        NetworkKind::Vpn(_) => flags.push(tr("service VPN ou proxy probable", "probable VPN or proxy service").into()),
        NetworkKind::Hosting(_) => flags.push(tr("adresse d'hébergeur ou de cloud", "hosting or cloud provider address").into()),
        NetworkKind::Unknown => {}
    }
    let mut listed = Vec::new();
    for (name, listing) in &deep.lists {
        match listing {
            Listing::Listed { bad: true, .. } => listed.push(*name),
            Listing::Listed { bad: false, .. } | Listing::Clean => {}
            Listing::Unknown(_) => unavailable += 1,
        }
    }
    if deep.lists.is_empty() {
        unavailable += 1;
    }
    if !listed.is_empty() {
        flags.push(tf!("listée par {}", "listed by {}", listed.join(", ")));
    }
    match &deep.second {
        Ok(second) => {
            if !compare(first, second).1 {
                flags.push(tr("positions contradictoires entre les deux sources (position peu fiable)", "contradictory positions between the two sources (unreliable position)").into());
            }
            if second.anycast {
                flags.push(tr("adresse anycast (servie depuis plusieurs endroits)", "anycast address (served from several places)").into());
            }
        }
        Err(_) => unavailable += 1,
    }
    (flags, unavailable)
}

fn or_dash(text: &str) -> &str {
    if text.is_empty() { "—" } else { text }
}

/// Lignes du tableau pour l'analyse approfondie.
pub fn deep_rows(kind: &NetworkKind, deep: &Deep, first: &Geo) -> Vec<(String, String)> {
    let mut rows = Vec::new();
    rows.push((
        tr("Sortie Tor", "Tor exit").to_string(),
        match &deep.tor {
            Ok(true) => tr("OUI : sortie du réseau Tor (liste officielle du projet Tor), le trafic vient d'un utilisateur anonymisé", "YES: Tor network exit (official Tor project list), the traffic comes from an anonymised user").to_string(),
            Ok(false) => tr("non (absente de la liste officielle des sorties Tor)", "no (absent from the official list of Tor exits)").to_string(),
            Err(why) => tf!("indisponible : {why}", "unavailable: {why}"),
        },
    ));
    if deep.lists.is_empty() {
        rows.push((tr("Réputation", "Reputation").to_string(), tr("indisponible : adresse illisible", "unavailable: unreadable address").to_string()));
    }
    for (name, listing) in &deep.lists {
        rows.push((
            tf!("Réputation : {name}", "Reputation: {name}"),
            match listing {
                Listing::Clean => tr("non listée", "not listed").to_string(),
                Listing::Listed { meaning, bad: true } => tf!("LISTÉE : {meaning}", "LISTED: {meaning}"),
                Listing::Listed { meaning, bad: false } => tf!("listée, {meaning}", "listed, {meaning}"),
                Listing::Unknown(why) => tf!("indisponible : {why}", "unavailable: {why}"),
            },
        ));
    }
    match &deep.second {
        Ok(second) => {
            let place = [second.country_code.as_str(), second.region.as_str(), second.city.as_str()].iter().filter(|s| !s.is_empty()).copied().collect::<Vec<_>>().join(", ");
            let network = match second.asn {
                Some(asn) => format!("AS{asn} {}", second.org).trim().to_string(),
                None => second.org.clone(),
            };
            rows.push((tr("Deuxième source (ipinfo.io)", "Second source (ipinfo.io)").to_string(), tf!("{} ; {}", "{}; {}", or_dash(&place), or_dash(&network))));
            rows.push((tr("Accord des deux sources", "Agreement of the two sources").to_string(), compare(first, second).0));
            if second.anycast {
                rows.push((tr("Adresse anycast", "Anycast address").to_string(), tr("oui : la même adresse est servie depuis plusieurs endroits, la position n'est qu'un exemple", "yes: the same address is served from several places, the position is only an example").to_string()));
            }
        }
        Err(why) => rows.push((tr("Deuxième source (ipinfo.io)", "Second source (ipinfo.io)").to_string(), tf!("indisponible : {why}", "unavailable: {why}"))),
    }
    let (flags, unavailable) = indices(kind, deep, first);
    let plural = if unavailable > 1 { "s" } else { "" };
    let tail = if unavailable > 0 { tf!(" ({unavailable} contrôle{plural} indisponible{plural})", " ({unavailable} check{plural} unavailable)") } else { String::new() };
    rows.push((
        tr("Indices relevés", "Indicators found").to_string(),
        if flags.is_empty() { tf!("aucun signe d'anonymisation ni de mauvaise réputation parmi les contrôles possibles{tail}", "no sign of anonymisation or bad reputation among the possible checks{tail}") } else { format!("{}{tail}", flags.join(tr(" ; ", "; "))) },
    ));
    rows
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::UdpSocket;
    use std::thread;

    #[test]
    fn network_kinds_come_from_whole_words_in_the_names() {
        assert_eq!(network_kind("Mullvad VPN AB", "", ""), NetworkKind::Vpn("mullvad"));
        assert_eq!(network_kind("", "Acme Proxy Services", ""), NetworkKind::Vpn("proxy"));
        assert_eq!(network_kind("OVH SAS", "OVH SAS", "ovh.com"), NetworkKind::Hosting("ovh"));
        assert_eq!(network_kind("Amazon.com, Inc.", "Amazon Technologies Inc.", "amazon.com"), NetworkKind::Hosting("amazon"));
        assert_eq!(network_kind("Hetzner Online GmbH", "", ""), NetworkKind::Hosting("hetzner"));
        assert_eq!(network_kind("", "Fast Cloud Servers Ltd", ""), NetworkKind::Hosting("servers"));
        // Un VPN prime sur un hébergeur ; les noms collés à d'autres lettres ne comptent pas.
        assert_eq!(network_kind("M247 Ltd", "NordVPN", ""), NetworkKind::Vpn("nordvpn"));
        assert_eq!(network_kind("Novhost Telecom", "", ""), NetworkKind::Unknown);
        assert_eq!(network_kind("Orange S.A.", "Orange", "orange.fr"), NetworkKind::Unknown);
        assert_eq!(network_kind("Free SAS", "", "free.fr"), NetworkKind::Unknown);
        assert_eq!(network_kind("Verizon Business", "", ""), NetworkKind::Unknown);
        assert!(network_kind_text(&NetworkKind::Hosting("ovh")).contains("« ovh »"));
    }

    #[test]
    fn the_tor_list_is_read_line_by_line() {
        let list = parse_tor_list("185.220.101.1\r\n\n  2a0b:f4c2::1 \nn'importe quoi\n# commentaire\n10.0.0.1\n");
        assert_eq!(list.len(), 3);
        assert!(list.contains(&"185.220.101.1".parse().unwrap()) && list.contains(&"2a0b:f4c2::1".parse().unwrap()));
        assert!(parse_tor_list("").is_empty());
    }

    #[test]
    fn blocklist_names_reverse_the_address() {
        assert_eq!(blocklist_name("1.2.3.4".parse().unwrap(), "zen.spamhaus.org"), "4.3.2.1.zen.spamhaus.org");
        let v6 = blocklist_name("2001:db8::1".parse().unwrap(), "zen.spamhaus.org");
        assert!(v6.starts_with("1.0.0.0.") && v6.ends_with(".8.b.d.0.1.0.0.2.zen.spamhaus.org"), "{v6}");
        assert_eq!(v6.matches('.').count(), 32 + 2);
    }

    #[test]
    fn response_codes_are_explained_and_graded() {
        assert_eq!(explain_code("zen.spamhaus.org", "127.0.0.2"), ("source de spam (SBL)".to_string(), true));
        assert!(explain_code("zen.spamhaus.org", "127.0.0.4").0.contains("XBL"));
        let pbl = explain_code("zen.spamhaus.org", "127.0.0.11");
        assert!(!pbl.1 && pbl.0.contains("sans gravité"), "{pbl:?}");
        assert_eq!(explain_code("dnsbl.dronebl.org", "127.0.0.9"), ("proxy ouvert".to_string(), true));
        assert!(explain_code("dnsbl.dronebl.org", "127.0.0.3").0.contains("127.0.0.3"));
        assert_eq!(explain_code("bl.spamcop.net", "127.0.0.2").0, "source de spam signalée");
    }

    /// Faux serveur DNS : répond à chaque requête selon `answer(nom demandé) -> (rcode, adresses A)`.
    fn fake_dns(answer: fn(&str) -> (u8, Vec<[u8; 4]>)) -> SocketAddr {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = socket.local_addr().unwrap();
        thread::spawn(move || {
            let mut buffer = [0u8; 512];
            while let Ok((n, from)) = socket.recv_from(&mut buffer) {
                let query = &buffer[..n];
                let mut name = Vec::new();
                let mut at = 12;
                while query[at] != 0 {
                    let len = query[at] as usize;
                    name.push(String::from_utf8_lossy(&query[at + 1..at + 1 + len]).into_owned());
                    at += len + 1;
                }
                let question_end = at + 1 + 4;
                let (rcode, addresses) = answer(&name.join("."));
                let mut reply = Vec::new();
                reply.extend_from_slice(&query[..2]);
                reply.extend_from_slice(&[0x81, 0x80 | rcode, 0, 1]);
                reply.extend_from_slice(&(addresses.len() as u16).to_be_bytes());
                reply.extend_from_slice(&[0, 0, 0, 0]);
                reply.extend_from_slice(&query[12..question_end]);
                for a in addresses {
                    reply.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
                    reply.extend_from_slice(&a);
                }
                let _ = socket.send_to(&reply, from);
            }
        });
        addr
    }

    fn answers(name: &str) -> (u8, Vec<[u8; 4]>) {
        if name.starts_with("4.3.2.1.zen.spamhaus.org") {
            (0, vec![[127, 0, 0, 4], [127, 0, 0, 11]])
        } else if name.starts_with("4.3.2.1.bl.spamcop.net") {
            (3, vec![])
        } else if name.starts_with("4.3.2.1.dnsbl.dronebl.org") {
            (0, vec![[127, 255, 255, 254]])
        } else {
            (2, vec![])
        }
    }

    #[test]
    fn the_blocklists_are_read_through_a_dns_server() {
        let server = fake_dns(answers);
        let ip: IpAddr = "1.2.3.4".parse().unwrap();
        let results = check_blocklists(server, ip);
        let get = |name: &str| results.iter().find(|(n, _)| *n == name).map(|(_, l)| l.clone()).unwrap();
        match get("Spamhaus ZEN") {
            Listing::Listed { meaning, bad } => assert!(bad && meaning.contains("XBL") && meaning.contains("PBL"), "{meaning}"),
            other => panic!("{other:?}"),
        }
        assert_eq!(get("SpamCop"), Listing::Clean);
        match get("DroneBL") {
            Listing::Unknown(why) => assert!(why.contains("refusé"), "{why}"),
            other => panic!("{other:?}"),
        }
        // Une adresse que le serveur ne sait pas traiter (SERVFAIL) n'est ni « propre » ni « listée ».
        let other: IpAddr = "9.9.9.9".parse().unwrap();
        assert!(matches!(check_blocklist(server, other, "bl.spamcop.net", Duration::from_secs(2)), Listing::Unknown(_)));
        // Seul « Postal Box Listing » : listée, mais sans gravité.
        fn pbl_only(_: &str) -> (u8, Vec<[u8; 4]>) {
            (0, vec![[127, 0, 0, 10]])
        }
        match check_blocklist(fake_dns(pbl_only), ip, "zen.spamhaus.org", Duration::from_secs(2)) {
            Listing::Listed { bad, .. } => assert!(!bad),
            other => panic!("{other:?}"),
        }
        // Serveur muet : « indisponible », pas de blocage.
        let silent = UdpSocket::bind("127.0.0.1:0").unwrap();
        assert!(matches!(check_blocklist(silent.local_addr().unwrap(), ip, "bl.spamcop.net", Duration::from_millis(300)), Listing::Unknown(_)));
    }

    const IPINFO: &str = r#"{"ip":"8.8.8.8","hostname":"dns.google","city":"Mountain View","region":"California","country":"US","loc":"37.4056,-122.0775","org":"AS15169 Google LLC","postal":"94043","timezone":"America/Los_Angeles","anycast":true}"#;

    fn first() -> Geo {
        Geo { ip: "8.8.8.8".into(), code: "US".into(), latitude: Some(37.386), longitude: Some(-122.0838), asn: Some(15169), ..Geo::default() }
    }

    #[test]
    fn the_second_source_is_read_and_compared() {
        let second = parse_second(IPINFO).unwrap();
        assert_eq!((second.country_code.as_str(), second.asn, second.org.as_str(), second.anycast), ("US", Some(15169), "Google LLC", true));
        assert_eq!(second.latitude, Some(37.4056));
        let (text, agree) = compare(&first(), &second);
        assert!(agree && text.starts_with("sources d'accord") && text.contains("même pays (US)") && text.contains("même réseau (AS15169)"), "{text}");
        assert!(text.contains("2 km") || text.contains("3 km"), "{text}");
        // Désaccord : pays et réseau différents.
        let other = Second { country_code: "DE".into(), asn: Some(24940), latitude: Some(50.11), longitude: Some(8.68), ..Second::default() };
        let (text, agree) = compare(&first(), &other);
        assert!(!agree && text.starts_with("sources en désaccord") && text.contains("pays différents (US d'un côté, DE de l'autre)") && text.contains("AS15169 et AS24940"), "{text}");
        // Même pays mais loin : les villes diffèrent.
        let far = Second { country_code: "US".into(), latitude: Some(40.71), longitude: Some(-74.0), asn: None, ..Second::default() };
        let (text, agree) = compare(&first(), &far);
        assert!(agree && text.contains("villes différentes"), "{text}");
        assert_eq!(compare(&Geo::default(), &Second::default()).0, "pas assez d'éléments pour comparer");
    }

    #[test]
    fn second_source_errors_are_explained() {
        assert!(parse_second(r#"{"error":{"title":"Wrong ip","message":"Please provide a valid IP address"}}"#).unwrap_err().contains("valid IP address"));
        assert!(parse_second("<html>").unwrap_err().contains("illisible"));
        assert!(parse_second("{}").is_err());
        let minimal = parse_second(r#"{"ip":"8.8.8.8","org":"Quelque Chose SA"}"#).unwrap();
        assert_eq!((minimal.asn, minimal.org.as_str(), minimal.latitude), (None, "Quelque Chose SA", None));
    }

    /// Faux service HTTP : répond `body` à chaque requête et mémorise les chemins demandés.
    fn fake_http(body: &'static str) -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
        let paths = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = paths.clone();
        thread::spawn(move || {
            while let Ok((mut stream, _)) = listener.accept() {
                let mut buffer = [0u8; 2048];
                let n = stream.read(&mut buffer).unwrap_or(0);
                let request = String::from_utf8_lossy(&buffer[..n]).to_string();
                seen.lock().unwrap().push(request.split_whitespace().nth(1).unwrap_or("").to_string());
                let _ = write!(stream, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
            }
        });
        (base, paths)
    }

    #[test]
    fn the_deep_analysis_gathers_the_three_checks_and_summarises_them() {
        let (tor_url, tor_paths) = fake_http("185.220.101.1\n8.8.8.8\n");
        let (geo2_url, geo2_paths) = fake_http(IPINFO);
        let dns = fake_dns(|name| if name.starts_with("8.8.8.8.zen.spamhaus.org") || name.starts_with("8.8.8.8.") { (0, vec![[127, 0, 0, 2]]) } else { (3, vec![]) });
        std::env::set_var("MULTITOOL_TOR_URL", format!("{tor_url}/torbulkexitlist"));
        std::env::set_var("MULTITOOL_GEO2_URL", &geo2_url);
        std::env::set_var("MULTITOOL_DNSBL_SERVER", dns.to_string());
        let geo = Geo { isp: "Google LLC".into(), org: "Google LLC".into(), ..first() };
        let deep = Deep::gather(&geo);
        std::env::remove_var("MULTITOOL_TOR_URL");
        std::env::remove_var("MULTITOOL_GEO2_URL");
        std::env::remove_var("MULTITOOL_DNSBL_SERVER");
        assert_eq!(tor_paths.lock().unwrap().as_slice(), ["/torbulkexitlist"]);
        assert_eq!(geo2_paths.lock().unwrap().as_slice(), ["/8.8.8.8/json"]);
        assert_eq!(deep.tor, Ok(true));
        assert!(deep.lists.iter().all(|(_, l)| matches!(l, Listing::Listed { bad: true, .. })), "{:?}", deep.lists);
        let kind = network_kind(&geo.isp, &geo.org, "");
        let rows = deep_rows(&kind, &deep, &geo);
        let value = |label: &str| rows.iter().find(|(l, _)| l == label).map(|(_, v)| v.clone()).unwrap_or_else(|| panic!("{label} absent : {rows:?}"));
        assert!(value("Sortie Tor").starts_with("OUI"));
        assert!(value("Réputation : SpamCop").starts_with("LISTÉE : source de spam signalée"));
        assert!(value("Deuxième source (ipinfo.io)").starts_with("US, California, Mountain View ; AS15169 Google LLC"), "{}", value("Deuxième source (ipinfo.io)"));
        assert!(value("Accord des deux sources").starts_with("sources d'accord"));
        assert!(value("Adresse anycast").starts_with("oui"));
        let flags = value("Indices relevés");
        assert!(flags.contains("sortie du réseau Tor") && flags.contains("hébergeur") && flags.contains("listée par Spamhaus ZEN") && flags.contains("anycast"), "{flags}");
        assert!(!flags.contains("indisponible"));
    }

    #[test]
    fn unavailable_checks_are_counted_not_hidden() {
        let deep = Deep { tor: Err("délai dépassé".into()), lists: vec![("SpamCop", Listing::Clean), ("DroneBL", Listing::Unknown("muet".into()))], second: Err("service introuvable".into()) };
        let (flags, unavailable) = indices(&NetworkKind::Unknown, &deep, &first());
        assert!(flags.is_empty());
        assert_eq!(unavailable, 3);
        let rows = deep_rows(&NetworkKind::Unknown, &deep, &first());
        let last = &rows.last().unwrap().1;
        assert!(last.starts_with("aucun signe") && last.ends_with("(3 contrôles indisponibles)"), "{last}");
        assert!(rows.iter().any(|(l, v)| l == "Sortie Tor" && v == "indisponible : délai dépassé"));
        assert!(rows.iter().any(|(l, v)| l == "Réputation : DroneBL" && v == "indisponible : muet"));
        // Une inscription « sans gravité » (PBL) ne compte pas comme un signe de mauvaise réputation.
        let calm = Deep { tor: Ok(false), lists: vec![("Spamhaus ZEN", Listing::Listed { meaning: "PBL".into(), bad: false })], second: Ok(Second { anycast: false, ..Second::default() }) };
        assert_eq!(indices(&NetworkKind::Unknown, &calm, &Geo::default()), (vec![], 0));
    }

    #[test]
    fn distances_match_known_values() {
        // Paris - Londres ≈ 344 km ; deux fois le même point = 0.
        let km = distance_km(48.8566, 2.3522, 51.5074, -0.1278);
        assert!((340.0..348.0).contains(&km), "{km}");
        assert!(distance_km(10.0, 10.0, 10.0, 10.0) < 0.001);
    }

    #[test]
    fn english_rows_findings_and_comparison() {
        use multitool_core::i18n::{with_lang, Lang};
        let geo = Geo { isp: "Google LLC".into(), org: "Google LLC".into(), ..first() };
        let second = Second { country_code: "FR".into(), region: "Île-de-France".into(), city: "Paris".into(), asn: Some(3215), org: "Orange".into(), latitude: Some(48.85), longitude: Some(2.35), anycast: true };
        let deep = Deep { tor: Ok(true), lists: vec![("SpamCop", Listing::Listed { meaning: "reported spam source".into(), bad: true }), ("DroneBL", Listing::Unknown("refused".into()))], second: Ok(second.clone()) };
        let (rows, comparison) = with_lang(Lang::En, || {
            let kind = network_kind(&geo.isp, &geo.org, "");
            (deep_rows(&kind, &deep, &geo), compare(&geo, &second))
        });
        let value = |label: &str| rows.iter().find(|(l, _)| l == label).map(|(_, v)| v.clone()).unwrap_or_else(|| panic!("{label} missing: {rows:?}"));
        assert!(value("Tor exit").starts_with("YES: Tor network exit"));
        assert!(value("Reputation: SpamCop").starts_with("LISTED: reported spam source"));
        assert!(value("Second source (ipinfo.io)").starts_with("FR, Île-de-France, Paris; AS3215 Orange"), "{rows:?}");
        assert!(value("Anycast address").starts_with("yes"));
        let flags = value("Indicators found");
        assert!(flags.contains("Tor network exit") && flags.contains("hosting or cloud") && flags.contains("listed by SpamCop") && flags.contains("contradictory positions"), "{flags}");
        assert!(flags.ends_with("(1 check unavailable)"), "{flags}");
        assert!(comparison.0.starts_with("sources disagree: different countries (US on one side, FR on the other)"), "{}", comparison.0);
        let none = with_lang(Lang::En, || compare(&Geo::default(), &Second { country_code: String::new(), region: String::new(), city: String::new(), asn: None, org: String::new(), latitude: None, longitude: None, anycast: false }));
        assert_eq!(none.0, "not enough elements to compare");
    }
}
