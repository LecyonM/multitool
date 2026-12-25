//! « Traceroute » : le chemin jusqu'à un site, saut par saut. S'appuie sur la commande du système
//! (`tracert` sous Windows, `traceroute` ou `tracepath` ailleurs) : sans droits administrateur,
//! c'est la seule méthode portable.

use std::collections::HashMap;
use std::io::{BufRead, BufReader};
use std::process::Stdio;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use crate::modules::ip_geolocation::{fetch_geo, Geo};
use multitool_core::i18n::tr;
use multitool_core::tf;
use multitool_core::i18n::LocalDecimal;
use multitool_core::{Field, Grid, Input, Output, ProgressUpdate, Utility, UtilityError, UtilityInfo};
use serde_json::json;

pub struct Traceroute;

const MAX_HOPS: usize = 30;

impl Utility for Traceroute {
    fn info(&self) -> UtilityInfo {
        UtilityInfo::new(
            "traceroute",
            tr("Traceroute", "Traceroute"),
            tr("Affiche le chemin suivi par vos données jusqu'à un site ou une machine, saut par saut, avec les temps de réponse.", "Shows the path your data takes to a site or machine, hop by hop, with the response times."),
            "Réseau",
        ).order(50)
    }

    fn fields(&self) -> Vec<Field> {
        vec![Field::text("host", tr("Site ou adresse à joindre", "Site or address to reach"))
            .default_value(json!("www.wikipedia.org"))
            .placeholder(tr("exemple.com ou 8.8.8.8", "example.com or 8.8.8.8"))]
    }

    fn run(&self, input: &Input) -> Result<Output, UtilityError> {
        self.run_with_progress(input, &|_| {})
    }

    fn run_with_progress(
        &self,
        input: &Input,
        progress: &dyn Fn(ProgressUpdate),
    ) -> Result<Output, UtilityError> {
        let host = clean_host(&input.string("host"))?;
        let (program, args) = command_for(&host).ok_or_else(|| {
            UtilityError::Failed(
                tr("Aucune commande de traceroute trouvée sur cette machine (`traceroute` ou `tracepath` à installer).", "No traceroute command found on this machine (`traceroute` or `tracepath` must be installed).").into(),
            )
        })?;
        let mut command = multitool_core::hidden_command(program);
        command.args(&args).stdout(Stdio::piped()).stderr(Stdio::null());
        let mut child = command
            .spawn()
            .map_err(|e| UtilityError::Failed(tf!("Impossible de lancer {program} : {e}", "Cannot start {program}: {e}")))?;
        let stdout = child.stdout.take().ok_or_else(|| UtilityError::Failed(tr("Sortie illisible.", "Unreadable output.").into()))?;
        let mut hops: Vec<Hop> = Vec::new();
        for line in BufReader::new(stdout).split(b'\n').map_while(Result::ok) {
            let line = String::from_utf8_lossy(&line).into_owned();
            if let Some(hop) = parse_hop(&line) {
                progress(ProgressUpdate::new(
                    hop.number as f64 / MAX_HOPS as f64,
                    tf!("Saut {} : {}", "Hop {}: {}", hop.number, hop.address.as_deref().unwrap_or(tr("pas de réponse", "no reply"))),
                ));
                if !hops.iter().any(|h| h.number == hop.number) {
                    hops.push(hop);
                }
            }
        }
        let _ = child.wait();
        let public: Vec<String> =
            hops.iter().filter_map(|h| h.address.clone()).filter(|a| zone(a) == "Internet").collect();
        build_output(&host, &hops, &locate(&public, Duration::from_secs(6)))
    }
}

/// Présente le chemin saut par saut (adresse, temps, lieu) ; erreur claire si aucun saut n'a pu être lu.
fn build_output(host: &str, hops: &[Hop], places: &HashMap<String, Geo>) -> Result<Output, UtilityError> {
    if hops.is_empty() {
        return Err(UtilityError::Failed(tf!(
            "Aucun saut lu : « {host} » est introuvable ou le réseau est coupé.", "No hop read: “{host}” cannot be found or the network is down."
        )));
    }
    let addresses: Vec<String> = hops.iter().filter_map(|h| h.address.clone()).collect();
    let names = reverse_names(&addresses, Duration::from_secs(3));
    let mut grid = Grid::new(&[tr("Saut", "Hop"), tr("Adresse", "Address"), tr("Temps", "Time"), tr("Nom", "Name"), tr("Zone", "Zone"), tr("Pays", "Country"), tr("Opérateur", "Operator"), tr("Position", "Position"), tr("Écart", "Gap")]);
    let mut previous: Option<f64> = None;
    let mut biggest: Option<(usize, f64)> = None;
    for hop in hops {
        let gap = match (previous, hop.time_ms) {
            (Some(before), Some(now)) => Some(now - before),
            _ => None,
        };
        if let Some(now) = hop.time_ms {
            previous = Some(now);
        }
        if let Some(g) = gap.filter(|g| *g > biggest.map_or(0.0, |(_, b)| b)) {
            biggest = Some((hop.number, g));
        }
        grid.push(vec![
            hop.number.to_string(),
            hop.address.clone().unwrap_or_else(|| tr("pas de réponse", "no reply").into()),
            hop.time_ms.map_or("—".into(), |t| format!("{t:.1} ms").local_decimal()),
            hop.address.as_ref().and_then(|a| names.get(a).cloned()).unwrap_or_else(|| "—".into()),
            hop.address.as_deref().map_or("—", zone).to_string(),
            hop.address.as_ref().and_then(|a| places.get(a)).map_or("—".into(), country_label),
            hop.address.as_ref().and_then(|a| places.get(a)).map_or("—".into(), operator_label),
            hop.address.as_ref().and_then(|a| places.get(a)).map_or("—".into(), position_label),
            gap.map_or("—".into(), |g| format!("{g:+.1} ms").local_decimal()),
        ]);
    }
    let silent = hops.iter().filter(|h| h.address.is_none()).count();
    let last = hops.last().filter(|h| h.address.is_some());
    let countries = countries_crossed(hops, places);
    let mut rows = vec![
        (tr("Destination", "Destination"), host.to_string()),
        (tr("Sauts", "Hops"), hops.len().to_string()),
        (tr("Sauts sans réponse", "Hops with no reply"), silent.to_string()),
        (tr("Arrivée", "Arrival"), if last.is_some() { tr("oui, dernier saut joint", "yes, last hop reached") } else { tr("non confirmée (pare-feu ou 30 sauts dépassés)", "not confirmed (firewall or 30 hops exceeded)") }.into()),
    ];
    if !countries.is_empty() {
        rows.push((tr("Pays traversés", "Countries crossed"), countries.join(" → ")));
    }
    if let Some((number, gap)) = biggest.filter(|(_, g)| *g >= 5.0) {
        rows.push((tr("Plus gros saut de temps", "Biggest time jump"), tf!("au saut {number} (+{gap:.0} ms) : liaison longue ou saturée à cet endroit", "at hop {number} (+{gap:.0} ms): long or saturated link at this point").local_decimal()));
    }
    Ok(Output::table(rows)
    .with_grid(grid)
    .with_text(tr("Un saut « pas de réponse » est fréquent : beaucoup de routeurs ignorent ces tests sans que le chemin soit coupé. Le premier saut est votre box ou routeur.", "A “no reply” hop is common: many routers ignore these tests without the path being cut. The first hop is your router.")))
}

/// « 🇫🇷 France » (ou « France » sans drapeau) ; « — » si le pays est inconnu.
fn country_label(geo: &Geo) -> String {
    match (geo.flag.is_empty(), geo.country.is_empty()) {
        (_, true) => "—".into(),
        (true, false) => geo.country.clone(),
        (false, false) => format!("{} {}", geo.flag, geo.country),
    }
}

/// Opérateur du saut : le fournisseur d'accès, à défaut l'organisation, avec le numéro d'AS.
fn operator_label(geo: &Geo) -> String {
    let name = if geo.isp.is_empty() { &geo.org } else { &geo.isp };
    match (name.is_empty(), geo.asn) {
        (true, None) => "—".into(),
        (true, Some(asn)) => format!("AS{asn}"),
        (false, None) => name.clone(),
        (false, Some(asn)) => format!("{name} (AS{asn})"),
    }
}

/// « 48.86, 2.35 » : lu par l'interface pour placer le saut sur la carte ; « — » si inconnu.
fn position_label(geo: &Geo) -> String {
    match (geo.latitude, geo.longitude) {
        (Some(lat), Some(lon)) => format!("{lat:.2}, {lon:.2}"),
        _ => "—".into(),
    }
}

/// Pays dans l'ordre où le chemin les traverse, sans répétition consécutive.
fn countries_crossed(hops: &[Hop], places: &HashMap<String, Geo>) -> Vec<String> {
    let mut list: Vec<String> = Vec::new();
    for geo in hops.iter().filter_map(|h| h.address.as_ref()).filter_map(|a| places.get(a)) {
        let label = country_label(geo);
        if label != "—" && list.last() != Some(&label) {
            list.push(label);
        }
    }
    list
}

/// Géolocalise les adresses publiques du chemin, en parallèle ; ce qui n'arrive pas avant `max`
/// (ou que le service refuse) est simplement absent du résultat : le tableau affiche « — ».
pub fn locate(addresses: &[String], max: Duration) -> HashMap<String, Geo> {
    let base = std::env::var("MULTITOOL_GEO_URL").unwrap_or_else(|_| "https://ipwho.is".to_string());
    let mut unique: Vec<&String> = addresses.iter().collect();
    unique.sort();
    unique.dedup();
    let (sender, receiver) = mpsc::channel();
    for address in unique {
        let (sender, base, address) = (sender.clone(), base.clone(), address.clone());
        thread::spawn(move || {
            if let Ok(geo) = fetch_geo(&base, Some(&address)) {
                let _ = sender.send((address, geo));
            }
        });
    }
    drop(sender);
    let deadline = Instant::now() + max;
    let mut found = HashMap::new();
    while let Some(left) = deadline.checked_duration_since(Instant::now()) {
        match receiver.recv_timeout(left) {
            Ok((address, geo)) => {
                found.insert(address, geo);
            }
            Err(_) => break,
        }
    }
    found
}

/// Où se situe une adresse du chemin : réseau local, opérateur (CGNAT) ou internet.
pub fn zone(address: &str) -> &'static str {
    match address.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(ip)) => {
            let o = ip.octets();
            if ip.is_loopback() {
                tr("Cette machine", "This machine")
            } else if ip.is_private() || ip.is_link_local() {
                tr("Réseau local (box / entreprise)", "Local network (router / company)")
            } else if o[0] == 100 && (64..128).contains(&o[1]) {
                tr("Réseau de l'opérateur (CGNAT)", "Operator network (CGNAT)")
            } else {
                tr("Internet", "Internet")
            }
        }
        Ok(std::net::IpAddr::V6(ip)) => {
            let s = ip.segments();
            if ip.is_loopback() {
                tr("Cette machine", "This machine")
            } else if s[0] & 0xffc0 == 0xfe80 || s[0] & 0xfe00 == 0xfc00 {
                tr("Réseau local (box / entreprise)", "Local network (router / company)")
            } else {
                tr("Internet", "Internet")
            }
        }
        Err(_) => "—",
    }
}

/// Noms (DNS inverse) des adresses, résolus en parallèle ; ce qui n'arrive pas avant `max` est abandonné.
pub fn reverse_names(addresses: &[String], max: Duration) -> HashMap<String, String> {
    let (sender, receiver) = mpsc::channel();
    let mut unique: Vec<&String> = addresses.iter().collect();
    unique.sort();
    unique.dedup();
    for address in &unique {
        let (sender, address) = (sender.clone(), (*address).clone());
        thread::spawn(move || {
            if let Ok(ip) = address.parse::<std::net::IpAddr>() {
                if let Ok(name) = dns_lookup::lookup_addr(&ip) {
                    if name != address {
                        let _ = sender.send((address, name));
                    }
                }
            }
        });
    }
    drop(sender);
    let deadline = Instant::now() + max;
    let mut names = HashMap::new();
    while let Some(left) = deadline.checked_duration_since(Instant::now()) {
        match receiver.recv_timeout(left) {
            Ok((address, name)) => {
                names.insert(address, name);
            }
            Err(_) => break,
        }
    }
    names
}

/// Nettoie le nom ou l'adresse saisi (retire `https://`, le chemin et le port) et vérifie qu'il est valide.
fn clean_host(text: &str) -> Result<String, UtilityError> {
    let host = text
        .trim()
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .split('/')
        .next()
        .unwrap_or("")
        .to_string();
    // Pas de tiret en tête (on ne laisse jamais une saisie devenir une option de la commande).
    let valid = !host.is_empty()
        && host.len() <= 253
        && !host.starts_with('-')
        && host.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '_'));
    if valid {
        Ok(host)
    } else {
        Err(UtilityError::InvalidInput(
            tr("Saisissez un nom de site ou une adresse valide, par exemple www.wikipedia.org.", "Enter a valid site name or address, for example www.wikipedia.org.").into(),
        ))
    }
}

/// Commande de traçage du système : `tracert` sous Windows, `traceroute` ou `tracepath` ailleurs ; `None` si aucune n'est installée.
pub(crate) fn command_for(host: &str) -> Option<(&'static str, Vec<String>)> {
    let h = host.to_string();
    if cfg!(windows) {
        return Some(("tracert", vec!["-d".into(), "-h".into(), "30".into(), "-w".into(), "1000".into(), h]));
    }
    let present = |name: &str| {
        std::env::var_os("PATH").is_some_and(|paths| std::env::split_paths(&paths).any(|dir| dir.join(name).is_file()))
    };
    if present("traceroute") {
        Some(("traceroute", vec!["-n".into(), "-m".into(), "30".into(), "-w".into(), "1".into(), "-q".into(), "1".into(), h]))
    } else if present("tracepath") {
        Some(("tracepath", vec!["-n".into(), h]))
    } else {
        None
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Hop {
    pub number: usize,
    pub address: Option<String>,
    pub time_ms: Option<f64>,
}

/// Lit une ligne de `tracert`, `traceroute -n` ou `tracepath -n` ; seuls les nombres et les adresses
/// comptent (donc la langue du système n'a pas d'importance).
pub fn parse_hop(line: &str) -> Option<Hop> {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    let first = tokens.first()?;
    let number: usize = first.trim_end_matches(':').parse().ok()?;
    if number == 0 || number > 255 {
        return None;
    }
    // tracepath écrit « 1?: [LOCALHOST] pmtu 1500 » ou « 1: 192.168.1.1 0.5ms » : on retire le suffixe « ? ».
    let rest = &tokens[1..];
    let address = rest.iter().find_map(|t| {
        let t = t.trim_matches(|c| c == '[' || c == ']' || c == '(' || c == ')');
        t.parse::<std::net::IpAddr>().ok().map(|ip| ip.to_string())
    });
    let mut time = None;
    for (i, token) in rest.iter().enumerate() {
        let cleaned = token.trim_start_matches('<');
        if let Some(value) = cleaned.strip_suffix("ms") {
            if let Ok(v) = value.parse::<f64>() {
                time = Some(v);
                break;
            }
        } else if let (Ok(v), Some(next)) = (cleaned.replace(',', ".").parse::<f64>(), rest.get(i + 1)) {
            if next.trim_start_matches('<') == "ms" {
                time = Some(v);
                break;
            }
        }
    }
    if address.is_none() && !rest.iter().any(|t| t.contains('*')) && time.is_none() {
        return None; // ligne de texte quelconque qui commence par un nombre
    }
    Some(Hop { number, address, time_ms: time })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hop(number: usize, address: Option<&str>, time: Option<f64>) -> Option<Hop> {
        Some(Hop { number, address: address.map(Into::into), time_ms: time })
    }

    #[test]
    fn windows_tracert_lines_are_read() {
        assert_eq!(parse_hop("  1    <1 ms    <1 ms    <1 ms  192.168.1.1"), hop(1, Some("192.168.1.1"), Some(1.0)));
        assert_eq!(parse_hop("  2     9 ms     8 ms    10 ms  80.10.20.30"), hop(2, Some("80.10.20.30"), Some(9.0)));
        assert_eq!(parse_hop("  3     *        *        *     Délai d'attente de la demande dépassé."), hop(3, None, None));
        assert_eq!(parse_hop("Détermination de l'itinéraire vers www.wikipedia.org [185.15.58.224]"), None);
        assert_eq!(parse_hop("Trace terminée."), None);
    }

    #[test]
    fn unix_traceroute_and_tracepath_lines_are_read() {
        assert_eq!(parse_hop(" 1  192.168.1.1  0.512 ms"), hop(1, Some("192.168.1.1"), Some(0.512)));
        assert_eq!(parse_hop(" 4  * "), hop(4, None, None));
        assert_eq!(parse_hop("traceroute to 1.1.1.1 (1.1.1.1), 30 hops max"), None);
        assert_eq!(parse_hop(" 2:  10.0.0.1   3.201ms"), hop(2, Some("10.0.0.1"), Some(3.201)));
        assert_eq!(parse_hop(" 1:  [LOCALHOST]                      pmtu 1500"), None);
        assert_eq!(parse_hop(" 9  2001:db8::1  12.4 ms"), hop(9, Some("2001:db8::1"), Some(12.4)));
    }

    #[test]
    fn hosts_are_validated_and_cannot_become_options() {
        assert_eq!(clean_host("https://www.wikipedia.org/wiki").unwrap(), "www.wikipedia.org");
        for bad in ["", "-h", "a b", "a;rm", "é.fr", "$(x)"] {
            assert!(clean_host(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_report_summarises_the_hops() {
        let hops = vec![
            Hop { number: 1, address: Some("192.168.1.1".into()), time_ms: Some(0.8) },
            Hop { number: 2, address: None, time_ms: None },
            Hop { number: 3, address: Some("1.1.1.1".into()), time_ms: Some(12.0) },
        ];
        let mut places = HashMap::new();
        places.insert(
            "1.1.1.1".to_string(),
            Geo { country: "Australia".into(), flag: "🇦🇺".into(), isp: "Cloudflare".into(), asn: Some(13335), latitude: Some(48.8566), longitude: Some(2.3522), ..Geo::default() },
        );
        let output = build_output("1.1.1.1", &hops, &places).unwrap();
        assert_eq!(output.table[2].value, "1");
        assert!(output.table[3].value.starts_with("oui"));
        let grid = output.grid.unwrap();
        assert_eq!(grid.rows[1][..3], ["2", "pas de réponse", "—"]);
        assert_eq!(grid.rows[0][4], "Réseau local (box / entreprise)");
        assert_eq!(grid.rows[2][4], "Internet");
        assert_eq!(grid.rows[2][5], "🇦🇺 Australia");
        assert_eq!(grid.rows[2][6], "Cloudflare (AS13335)");
        assert_eq!(grid.rows[0][5], "—");
        assert_eq!(grid.rows[2][8], "+11,2 ms");
        assert_eq!(grid.rows[2][7], "48.86, 2.35");
        assert!(output.table.iter().any(|e| e.label == "Pays traversés" && e.value == "🇦🇺 Australia"));
        assert!(output.table.iter().any(|e| e.label == "Plus gros saut de temps"));
        assert!(build_output("x.fr", &[], &HashMap::new()).is_err());
    }

    #[test]
    fn operators_and_countries_are_labelled_and_deduplicated() {
        let fr = Geo { country: "France".into(), org: "Orange".into(), ..Geo::default() };
        assert_eq!(country_label(&fr), "France");
        assert_eq!(operator_label(&fr), "Orange");
        assert_eq!(operator_label(&Geo { asn: Some(5), ..Geo::default() }), "AS5");
        assert_eq!(country_label(&Geo::default()), "—");
        assert_eq!(operator_label(&Geo::default()), "—");
        let hops: Vec<Hop> = ["1.1.1.1", "1.1.1.2", "2.2.2.2", "1.1.1.1"]
            .iter()
            .enumerate()
            .map(|(i, a)| Hop { number: i + 1, address: Some(a.to_string()), time_ms: Some(1.0) })
            .collect();
        let de = Geo { country: "Germany".into(), ..Geo::default() };
        let places = HashMap::from([("1.1.1.1".into(), fr.clone()), ("1.1.1.2".into(), fr), ("2.2.2.2".into(), de)]);
        assert_eq!(countries_crossed(&hops, &places), ["France", "Germany", "France"]);
    }

    #[test]
    fn unreachable_geolocation_leaves_the_hops_unlocated() {
        std::env::set_var("MULTITOOL_GEO_URL", "http://127.0.0.1:1");
        assert!(locate(&["8.8.8.8".to_string()], Duration::from_secs(2)).is_empty());
        std::env::remove_var("MULTITOOL_GEO_URL");
    }

    #[test]
    fn the_english_result_keeps_the_column_names_the_map_relies_on() {
        use multitool_core::i18n::{with_lang, Lang};
        let hops = vec![
            Hop { number: 1, address: Some("192.168.1.1".into()), time_ms: Some(1.0) },
            Hop { number: 2, address: None, time_ms: None },
            Hop { number: 3, address: Some("8.8.8.8".into()), time_ms: Some(12.5) },
        ];
        let output = with_lang(Lang::En, || build_output("example.com", &hops, &HashMap::new()).unwrap());
        let grid = output.grid.expect("grid");
        assert_eq!(grid.columns[0], "Hop");
        assert!(grid.columns.iter().any(|c| c == "Position"));
        assert_eq!(grid.rows[1][1], "no reply");
        assert!(output.table.iter().any(|row| row.label == "Hops with no reply"));
        let french = with_lang(Lang::Fr, || build_output("example.com", &hops, &HashMap::new()).unwrap());
        assert_eq!(french.grid.expect("grid").columns[0], "Saut");
    }

    #[test]
    fn zones_and_local_names_are_found() {
        assert_eq!(zone("10.1.2.3"), "Réseau local (box / entreprise)");
        assert_eq!(zone("100.72.0.1"), "Réseau de l'opérateur (CGNAT)");
        assert_eq!(zone("8.8.8.8"), "Internet");
        assert_eq!(zone("fe80::1"), "Réseau local (box / entreprise)");
        assert_eq!(zone("pas une ip"), "—");
        let names = reverse_names(&["127.0.0.1".to_string(), "pas une ip".to_string()], Duration::from_secs(2));
        assert!(!names.contains_key("pas une ip"));
    }
}
