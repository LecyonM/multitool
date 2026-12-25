//! Mode par lot : extrait les adresses IP d'un texte libre (liste, journal de pare-feu ou de serveur), garde les publiques
//! les plus fréquentes et les localise une à une (quatre requêtes à la fois), en s'arrêtant si le service limite le débit.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Mutex;

use multitool_core::i18n::tr;
use multitool_core::tf;
use multitool_core::{Grid, Output};

use super::{fetch_geo, is_public, Geo};

/// Nombre maximal d'adresses localisées par lot.
pub const MAX_BATCH: usize = 40;
const WORKERS: usize = 4;

/// Adresse IP lue dans un mot du texte : « 1.2.3.4 », « ::1 », « 1.2.3.4: » (ponctuation de journal) ou « 1.2.3.4:443 ».
fn parse_token(token: &str) -> Option<IpAddr> {
    if let Ok(ip) = token.parse::<IpAddr>() {
        return Some(ip);
    }
    let trimmed = token.trim_end_matches(['.', ':']);
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Some(ip);
    }
    let (host, port) = trimmed.rsplit_once(':')?;
    if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    host.parse::<Ipv4Addr>().ok().map(IpAddr::V4)
}

/// Adresses IP d'un texte, dans l'ordre de première apparition, avec leur nombre d'occurrences.
pub fn extract_ips(text: &str) -> Vec<(IpAddr, usize)> {
    let mut order: Vec<IpAddr> = Vec::new();
    let mut counts: HashMap<IpAddr, usize> = HashMap::new();
    for token in text.split(|c: char| !(c.is_ascii_hexdigit() || c == '.' || c == ':')) {
        if let Some(ip) = parse_token(token) {
            let count = counts.entry(ip).or_insert(0);
            if *count == 0 {
                order.push(ip);
            }
            *count += 1;
        }
    }
    order.into_iter().map(|ip| (ip, counts[&ip])).collect()
}

/// Type de réseau en quelques mots (colonne du tableau).
fn kind_label(geo: &Geo) -> &'static str {
    match super::signals::network_kind(&geo.isp, &geo.org, &geo.domain) {
        super::signals::NetworkKind::Vpn(_) => tr("VPN ou proxy probable", "VPN or proxy probable"),
        super::signals::NetworkKind::Hosting(_) => tr("Hébergeur probable", "Hosting provider probable"),
        super::signals::NetworkKind::Unknown => "—",
    }
}

/// Ce qu'un lot a trouvé et localisé.
pub struct Batch {
    /// Adresses distinctes trouvées dans le texte.
    pub distinct: usize,
    /// Occurrences au total.
    pub occurrences: usize,
    /// Adresses privées, locales ou réservées, ignorées.
    pub ignored: usize,
    /// Adresses publiques au-delà de `MAX_BATCH`, non interrogées.
    pub skipped: usize,
    pub results: Vec<(IpAddr, usize, Result<Geo, String>)>,
}

/// Localise les adresses publiques les plus fréquentes d'un texte auprès du service `base`.
pub fn run_batch(base: &str, text: &str) -> Batch {
    let found = extract_ips(text);
    let distinct = found.len();
    let occurrences = found.iter().map(|(_, n)| n).sum();
    let mut public: Vec<(IpAddr, usize)> = found.into_iter().filter(|(ip, _)| is_public(*ip)).collect();
    let ignored = distinct - public.len();
    public.sort_by_key(|(_, n)| std::cmp::Reverse(*n)); // tri stable : à égalité, ordre d'apparition
    let skipped = public.len().saturating_sub(MAX_BATCH);
    public.truncate(MAX_BATCH);

    let next = AtomicUsize::new(0);
    let limited = AtomicBool::new(false);
    let slots: Vec<Mutex<Option<Result<Geo, String>>>> = public.iter().map(|_| Mutex::new(None)).collect();
    std::thread::scope(|scope| {
        for _ in 0..WORKERS.min(public.len()) {
            scope.spawn(|| loop {
                let i = next.fetch_add(1, Ordering::SeqCst);
                let Some((ip, _)) = public.get(i) else { break };
                let result = if limited.load(Ordering::SeqCst) {
                    Err(tr("non interrogée : le service a limité le débit", "not queried: the service limited the rate").to_string())
                } else {
                    let r = fetch_geo(base, Some(&ip.to_string()));
                    if r.as_ref().is_err_and(|e| e.starts_with("Trop de demandes")) {
                        limited.store(true, Ordering::SeqCst);
                    }
                    r
                };
                *slots[i].lock().unwrap_or_else(|p| p.into_inner()) = Some(result);
            });
        }
    });
    let results = public
        .into_iter()
        .zip(slots)
        .map(|((ip, n), slot)| (ip, n, slot.into_inner().unwrap_or_else(|p| p.into_inner()).unwrap_or_else(|| Err(tr("non interrogée", "not queried").into()))))
        .collect();
    Batch { distinct, occurrences, ignored, skipped, results }
}

/// Tableau de synthèse, grille des adresses localisées et rappel sur ce qui est envoyé au service.
pub fn render(batch: &Batch) -> Output {
    let ok = batch.results.iter().filter(|(_, _, r)| r.is_ok()).count();
    let failed = batch.results.len() - ok;
    let mut summary = vec![
        (tr("Adresses trouvées", "Addresses found").to_string(), tf!("{} distincte(s), {} occurrence(s)", "{} distinct, {} occurrence(s)", batch.distinct, batch.occurrences)),
        (tr("Adresses publiques interrogées", "Public addresses queried").to_string(), batch.results.len().to_string()),
    ];
    if batch.ignored > 0 {
        summary.push((tr("Ignorées (privées ou réservées)", "Ignored (private or reserved)").into(), batch.ignored.to_string()));
    }
    if batch.skipped > 0 {
        summary.push((tr("Non interrogées (au-delà de la limite)", "Not queried (beyond the limit)").into(), tf!("{} : seules les {MAX_BATCH} plus fréquentes sont localisées", "{}: only the {MAX_BATCH} most frequent are located", batch.skipped)));
    }
    if failed > 0 {
        summary.push((tr("Sans résultat", "No result").into(), failed.to_string()));
    }
    let mut by_country: HashMap<String, usize> = HashMap::new();
    for (_, n, result) in &batch.results {
        if let Ok(geo) = result {
            let name = if geo.country.is_empty() { tr("inconnu", "unknown").to_string() } else { geo.country.clone() };
            *by_country.entry(name).or_default() += n;
        }
    }
    let mut countries: Vec<(String, usize)> = by_country.into_iter().collect();
    countries.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    if !countries.is_empty() {
        summary.push((tr("Pays les plus fréquents", "Most frequent countries").into(), countries.iter().take(5).map(|(c, n)| format!("{c} ×{n}")).collect::<Vec<_>>().join(", ")));
    }

    let hosted = batch.results.iter().filter(|(_, _, r)| r.as_ref().is_ok_and(|geo| kind_label(geo) != "—")).count();
    if hosted > 0 {
        summary.push((tr("Hébergeurs ou VPN probables", "Probable hosts or VPNs").into(), tf!("{hosted} adresse(s) : voir la colonne « Type de réseau »", "{hosted} address(es): see the “Network type” column")));
    }

    let mut grid = Grid::new(&[tr("Adresse", "Address"), tr("Occurrences", "Occurrences"), tr("Pays", "Country"), tr("Région", "Region"), tr("Ville", "City"), tr("Fournisseur ou organisation", "Provider or organisation"), tr("Réseau (AS)", "Network (AS)"), tr("Type de réseau", "Network type")]);
    for (ip, n, result) in &batch.results {
        match result {
            Ok(geo) => {
                let provider = if geo.isp.is_empty() { geo.org.clone() } else { geo.isp.clone() };
                let country = [geo.flag.as_str(), geo.country.as_str()].iter().filter(|s| !s.is_empty()).copied().collect::<Vec<_>>().join(" ");
                grid.push(vec![ip.to_string(), n.to_string(), country, geo.region.clone(), geo.city.clone(), provider, geo.asn.filter(|a| *a > 0).map(|a| format!("AS{a}")).unwrap_or_default(), kind_label(geo).into()]);
            }
            Err(reason) => grid.push(vec![ip.to_string(), n.to_string(), tf!("Erreur : {reason}", "Error: {reason}"), String::new(), String::new(), String::new(), String::new(), String::new()]),
        }
    }
    let text = if batch.results.is_empty() {
        tr("Aucune adresse IP publique trouvée dans le texte : les adresses privées, locales et réservées sont ignorées.", "No public IP address found in the text: private, local and reserved addresses are ignored.").to_string()
    } else {
        tr("Chaque adresse publique est envoyée au service de géolocalisation (ipwho.is) : ne collez pas un journal dont les adresses sont confidentielles. La position est celle du fournisseur d'accès (ville ou région), pas celle d'une personne ; les adresses en tête de liste sont les plus fréquentes du texte.", "Each public address is sent to the geolocation service (ipwho.is): do not paste a log whose addresses are confidential. The position is that of the internet provider (city or region), not of a person; addresses at the top of the list are the most frequent in the text.").to_string()
    };
    Output::table(summary).with_grid(grid).with_text(text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    /// Faux service : répond selon l'adresse demandée (1.x → Australie, 9.9.9.9 → erreur, 7.7.7.7 → limite de débit, 6.x → réponse lente, le reste → États-Unis).
    fn fake_service() -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            while let Ok((mut stream, _)) = listener.accept() {
                std::thread::spawn(move || {
                    let mut buffer = [0u8; 2048];
                    let n = stream.read(&mut buffer).unwrap_or(0);
                    let request = String::from_utf8_lossy(&buffer[..n]).to_string();
                    let ip = request.split_whitespace().nth(1).unwrap_or("/").trim_start_matches('/').to_string();
                    if ip.starts_with("6.") {
                        std::thread::sleep(std::time::Duration::from_millis(250)); // réponse lente : laisse la limite se déclarer avant la suite
                    }
                    let (status, body) = match ip.as_str() {
                        "7.7.7.7" => ("429 Too Many Requests", String::new()),
                        "9.9.9.9" => ("200 OK", r#"{"success":false,"message":"Invalid IP address"}"#.to_string()),
                        _ => {
                            let (country, code, city, asn) = if ip.starts_with('1') { ("Australia", "AU", "Sydney", 13335) } else { ("United States", "US", "Mountain View", 15169) };
                            ("200 OK", format!(r#"{{"ip":"{ip}","success":true,"type":"IPv4","country":"{country}","country_code":"{code}","region":"R","city":"{city}","connection":{{"asn":{asn},"org":"Org {ip}","isp":"FAI {ip}"}}}}"#))
                        }
                    };
                    let _ = write!(stream, "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                });
            }
        });
        format!("http://127.0.0.1:{port}")
    }

    #[test]
    fn addresses_are_found_in_free_text_and_counted() {
        let log = "Dec 24 10:00:01 fw kernel: DROP IN=eth0 SRC=203.0.113.9 DST=192.168.1.5 PROTO=TCP SPT=4444 DPT=22\n\
                   Dec 24 10:00:02 sshd[1]: Failed password from 198.51.100.7 port 5000 ssh2\n\
                   Dec 24 10:00:03 connexion 198.51.100.7:443, puis (198.51.100.7). Version 1.2.3, MAC aa:bb:cc:dd:ee:ff, heure 12:30:45.\n\
                   IPv6 [2001:4860:4860::8888]:53 et ::1 et 10.0.0.1: refusée";
        let found = extract_ips(log);
        let list: Vec<(String, usize)> = found.iter().map(|(ip, n)| (ip.to_string(), *n)).collect();
        assert_eq!(
            list,
            vec![
                ("203.0.113.9".to_string(), 1),
                ("192.168.1.5".to_string(), 1),
                ("198.51.100.7".to_string(), 3),
                ("2001:4860:4860::8888".to_string(), 1),
                ("::1".to_string(), 1),
                ("10.0.0.1".to_string(), 1),
            ]
        );
        assert!(extract_ips("rien ici : 12:30:45, 1.2.3, version 4.5.6.7.8, dead:beef").is_empty());
        assert!(extract_ips("").is_empty());
    }

    #[test]
    fn a_batch_keeps_public_addresses_by_frequency_and_explains_failures() {
        let base = fake_service();
        let text = "8.8.8.8 1.1.1.1 1.1.1.1 192.168.0.1 8.8.4.4 9.9.9.9 8.8.8.8 1.1.1.1 127.0.0.1";
        let batch = run_batch(&base, text);
        assert_eq!((batch.distinct, batch.occurrences, batch.ignored, batch.skipped), (6, 9, 2, 0));
        let order: Vec<String> = batch.results.iter().map(|(ip, n, _)| format!("{ip}×{n}")).collect();
        assert_eq!(order, vec!["1.1.1.1×3", "8.8.8.8×2", "8.8.4.4×1", "9.9.9.9×1"]);
        assert_eq!(batch.results[0].2.as_ref().unwrap().city, "Sydney");
        assert!(batch.results[3].2.as_ref().unwrap_err().contains("Invalid IP address"));

        let out = render(&batch);
        let value = |label: &str| out.table.iter().find(|e| e.label == label).map(|e| e.value.clone());
        assert_eq!(value("Adresses trouvées").as_deref(), Some("6 distincte(s), 9 occurrence(s)"));
        assert_eq!(value("Adresses publiques interrogées").as_deref(), Some("4"));
        assert_eq!(value("Ignorées (privées ou réservées)").as_deref(), Some("2"));
        assert_eq!(value("Sans résultat").as_deref(), Some("1"));
        assert_eq!(value("Pays les plus fréquents").as_deref(), Some("Australia ×3, United States ×3"));
        let grid = out.grid.unwrap();
        assert_eq!(grid.columns.len(), 8);
        assert_eq!(grid.rows[0], vec!["1.1.1.1", "3", "Australia", "R", "Sydney", "FAI 1.1.1.1", "AS13335", "—"]);
        assert!(grid.rows[3][2].starts_with("Erreur : ") && grid.rows[3][2].contains("Invalid IP address"));
        assert!(out.text.contains("ipwho.is"));
    }

    #[test]
    fn a_rate_limit_stops_the_batch_and_the_rest_is_not_queried() {
        let base = fake_service();
        // 7.7.7.7 est la plus fréquente : elle part la première et déclenche la limite ; les autres (lentes) sont déjà en cours.
        let batch = run_batch(&base, "7.7.7.7 7.7.7.7 7.7.7.7 6.6.6.1 6.6.6.2 6.6.6.3 6.6.6.4 6.6.6.5 6.6.6.6 6.6.6.7");
        assert!(batch.results[0].2.as_ref().unwrap_err().starts_with("Trop de demandes"));
        let skipped = batch.results.iter().filter(|(_, _, r)| r.as_ref().is_err_and(|e| e.contains("limité le débit"))).count();
        assert_eq!(skipped, 4, "les 3 en cours finissent, les 4 suivantes ne sont pas interrogées : {:?}", batch.results.iter().map(|r| r.2.is_ok()).collect::<Vec<_>>());
    }

    #[test]
    fn a_long_list_is_cut_at_the_limit_and_says_so() {
        let base = fake_service();
        let text: String = (1..=45).map(|i| format!("8.8.{i}.1 ")).collect();
        let batch = run_batch(&base, &text);
        assert_eq!((batch.results.len(), batch.skipped), (MAX_BATCH, 5));
        let out = render(&batch);
        assert!(out.table.iter().any(|e| e.label.starts_with("Non interrogées") && e.value.starts_with("5 ")));
        assert_eq!(render(&run_batch(&base, "192.168.1.1 10.0.0.1")).text, "Aucune adresse IP publique trouvée dans le texte : les adresses privées, locales et réservées sont ignorées.");
    }

    #[test]
    fn the_english_batch_report_has_english_labels() {
        use multitool_core::i18n::{with_lang, Lang};
        let base = fake_service();
        let batch = run_batch(&base, "8.8.8.8 1.1.1.1 1.1.1.1 192.168.0.1 8.8.4.4 9.9.9.9");
        let out = with_lang(Lang::En, || render(&batch));
        let value = |label: &str| out.table.iter().find(|e| e.label == label).map(|e| e.value.clone());
        assert_eq!(value("Addresses found").as_deref(), Some("5 distinct, 6 occurrence(s)"));
        assert_eq!(value("Public addresses queried").as_deref(), Some("4"));
        assert_eq!(value("Ignored (private or reserved)").as_deref(), Some("1"));
        assert_eq!(value("No result").as_deref(), Some("1"));
        let grid = out.grid.unwrap();
        assert_eq!(grid.columns, ["Address", "Occurrences", "Country", "Region", "City", "Provider or organisation", "Network (AS)", "Network type"]);
        assert!(grid.rows.iter().any(|r| r[2].starts_with("Error: ")), "{:?}", grid.rows);
        assert!(out.text.contains("ipwho.is"));
    }
}
