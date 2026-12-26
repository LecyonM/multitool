//! « Géolocalisation d'une adresse IP » : pays, région, ville approximative, fuseau horaire, fournisseur d'accès et réseau (ASN)
//! d'une adresse IP publique (ou d'un nom de site, ou de votre propre adresse), d'après le service `ipwho.is`.
//! L'analyse approfondie ajoute le type de réseau (hébergeur, VPN), la sortie Tor, la réputation (listes noires DNS) et une deuxième source
//! de position (voir `signals.rs`).

pub(crate) mod batch;
pub(crate) mod signals;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, ToSocketAddrs};
use std::time::Duration;

use multitool_core::i18n::tr;
use multitool_core::tf;
use multitool_core::{Field, Input, Output, Utility, UtilityError, UtilityInfo};
use serde_json::Value;

pub fn register(registry: &mut multitool_core::Registry) {
    registry.register(Box::new(IpGeolocation));
}

pub struct IpGeolocation;

const SERVICE: &str = "https://ipwho.is";

impl Utility for IpGeolocation {
    fn info(&self) -> UtilityInfo {
        UtilityInfo::new(
            "ip_geolocation",
            tr("Géolocalisation d'une adresse IP", "IP address geolocation"),
            tr("Pays, région, ville approximative, fuseau horaire, fournisseur d'accès et réseau d'une adresse IP publique, d'un nom de site ou de la vôtre.", "Country, region, approximate city, time zone, internet provider and network of a public IP address, a website name or your own."),
            "Internet",
        ).watchable()
        .order(22)
    }

    fn fields(&self) -> Vec<Field> {
        vec![Field::text("ip", tr("Adresse IP publique ou nom de site (vide = ma propre adresse)", "Public IP address or website name (empty = my own address)"))
            .placeholder(tr("8.8.8.8, 2001:4860:4860::8888 ou wikipedia.org", "8.8.8.8, 2001:4860:4860::8888 or wikipedia.org"))
            .optional(),
        Field::textarea("batch", tr("Plusieurs adresses, ou un journal à analyser (pare-feu, serveur…) : les adresses IP sont extraites du texte, les 40 plus fréquentes sont localisées (remplace le champ ci-dessus ; envoyées à ipwho.is)", "Several addresses, or a log to analyse (firewall, server…): IP addresses are extracted from the text, the 40 most frequent are located (replaces the field above; sent to ipwho.is)"))
            .placeholder(tr("8.8.8.8\n1.1.1.1:443\nou collez des lignes de journal", "8.8.8.8\n1.1.1.1:443\nor paste log lines"))
            .optional().advanced(),
        Field::checkbox("deep", tr("Analyse approfondie : sortie Tor, listes de réputation et deuxième source de position (contacte check.torproject.org, ipinfo.io et des listes noires DNS ; une seule adresse)", "Deep analysis: Tor exit, reputation lists and a second position source (contacts check.torproject.org, ipinfo.io and DNS blocklists; a single address)"))
            .default_value(serde_json::json!(false))]
    }

    fn run(&self, input: &Input) -> Result<Output, UtilityError> {
        let base = std::env::var("MULTITOOL_GEO_URL").unwrap_or_else(|_| SERVICE.to_string());
        let list = input.string("batch");
        if !list.trim().is_empty() {
            return Ok(batch::render(&batch::run_batch(&base, &list)));
        }
        let raw = input.string("ip");
        let raw = raw.trim();
        let (target, resolved_from) = resolve_target(raw).map_err(UtilityError::InvalidInput)?;
        let geo = fetch_geo(&base, target.as_deref()).map_err(UtilityError::Failed)?;
        let deep = input.bool("deep").then(|| signals::Deep::gather(&geo));
        Ok(render(&geo, resolved_from.as_deref(), raw.is_empty(), deep.as_ref()))
    }
}

/// Adresse à interroger (`None` = celle de l'appelant) et, si on est parti d'un nom, ce nom.
pub fn resolve_target(raw: &str) -> Result<(Option<String>, Option<String>), String> {
    if raw.is_empty() {
        return Ok((None, None));
    }
    if let Ok(ip) = raw.parse::<IpAddr>() {
        check_public(ip)?;
        return Ok((Some(ip.to_string()), None));
    }
    if raw.contains(['/', ' ', '@']) || !raw.contains('.') && !raw.contains(':') {
        return Err(tr("Saisissez une adresse IP (8.8.8.8) ou un nom de site (wikipedia.org).", "Enter an IP address (8.8.8.8) or a website name (wikipedia.org).").into());
    }
    let host = raw.trim_start_matches("https://").trim_start_matches("http://").trim_end_matches('/');
    let addresses: Vec<IpAddr> = (host, 0)
        .to_socket_addrs()
        .map_err(|_| tf!("« {host} » est introuvable : vérifiez l'orthographe et votre connexion.", "“{host}” cannot be found: check the spelling and your connection."))?
        .map(|s| s.ip())
        .collect();
    let ip = addresses.iter().find(|a| a.is_ipv4()).or(addresses.first()).copied().ok_or_else(|| tf!("« {host} » n'a pas d'adresse.", "“{host}” has no address."))?;
    check_public(ip)?;
    Ok((Some(ip.to_string()), Some(host.to_string())))
}

/// Refuse les adresses qui n'ont pas de position sur la carte : privées, locales, réservées.
pub fn check_public(ip: IpAddr) -> Result<(), String> {
    if is_public(ip) {
        Ok(())
    } else {
        Err(tf!(
            "{ip} n'est pas une adresse publique (réseau local, boucle locale ou plage réservée) : elle n'a pas de position sur la carte. Laissez le champ vide pour connaître celle de votre connexion.", "{ip} is not a public address (local network, loopback or reserved range): it has no position on the map. Leave the field empty to get that of your connection."
        ))
    }
}

/// Vrai pour une adresse routable sur Internet (ni privée, ni locale, ni réservée) : seules celles-ci peuvent être localisées.
pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4.is_documentation()
                || (o[0] == 100 && (64..128).contains(&o[1]))
                || o[0] == 0
                || o[0] >= 240
                || (o[0] == 198 && (o[1] == 18 || o[1] == 19)))
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || s[0] & 0xffc0 == 0xfe80
                || s[0] & 0xfe00 == 0xfc00
                || (s[0] == 0x2001 && s[1] == 0x0db8))
                && v6.to_ipv4_mapped().is_none_or(|v4: Ipv4Addr| is_public(IpAddr::V4(v4)))
                && v6 != Ipv6Addr::LOCALHOST
        }
    }
}

/// Résultat lu dans la réponse du service.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Geo {
    pub ip: String,
    pub kind: String,
    pub continent: String,
    pub country: String,
    pub code: String,
    pub flag: String,
    pub region: String,
    pub city: String,
    pub postal: String,
    pub latitude: Option<f64>,
    pub longitude: Option<f64>,
    pub timezone: String,
    pub utc: String,
    pub local_time: String,
    pub isp: String,
    pub org: String,
    pub asn: Option<u64>,
    pub domain: String,
    pub eu: Option<bool>,
}

/// Lit la réponse du service de géolocalisation ; une erreur du service est expliquée en français.
pub fn parse_geo(text: &str) -> Result<Geo, String> {
    let v: Value = serde_json::from_str(text).map_err(|_| tr("Réponse illisible du service de géolocalisation.", "Unreadable answer from the geolocation service.").to_string())?;
    if v.get("success").and_then(Value::as_bool) == Some(false) {
        let message = v.get("message").and_then(Value::as_str).unwrap_or(tr("adresse refusée", "address refused"));
        return Err(tf!("Le service n'a pas pu localiser cette adresse : {message}.", "The service could not locate this address: {message}."));
    }
    let s = |value: &Value, key: &str| value.get(key).and_then(Value::as_str).unwrap_or("").to_string();
    let connection = v.get("connection").cloned().unwrap_or(Value::Null);
    let timezone = v.get("timezone").cloned().unwrap_or(Value::Null);
    let flag = v.get("flag").cloned().unwrap_or(Value::Null);
    let ip = s(&v, "ip");
    if ip.is_empty() {
        return Err(tr("Le service n'a renvoyé aucune adresse.", "The service returned no address.").into());
    }
    Ok(Geo {
        ip,
        kind: s(&v, "type"),
        continent: s(&v, "continent"),
        country: s(&v, "country"),
        code: s(&v, "country_code"),
        flag: s(&flag, "emoji"),
        region: s(&v, "region"),
        city: s(&v, "city"),
        postal: s(&v, "postal"),
        latitude: v.get("latitude").and_then(Value::as_f64),
        longitude: v.get("longitude").and_then(Value::as_f64),
        timezone: s(&timezone, "id"),
        utc: s(&timezone, "utc"),
        local_time: s(&timezone, "current_time"),
        isp: s(&connection, "isp"),
        org: s(&connection, "org"),
        asn: connection.get("asn").and_then(Value::as_u64),
        domain: s(&connection, "domain"),
        eu: v.get("is_eu").and_then(Value::as_bool),
    })
}

/// Interroge le service de géolocalisation (délai de 10 s) pour une adresse, ou pour l'adresse publique de cette connexion si aucune n'est donnée.
pub fn fetch_geo(base: &str, ip: Option<&str>) -> Result<Geo, String> {
    let config = ureq::Agent::config_builder()
        .user_agent("Multitool (géolocalisation IP)")
        .http_status_as_error(false)
        .timeout_global(Some(Duration::from_secs(10)))
        .build();
    let agent = ureq::Agent::new_with_config(config);
    let url = match ip {
        Some(ip) => format!("{}/{ip}", base.trim_end_matches('/')),
        None => format!("{}/", base.trim_end_matches('/')),
    };
    let mut response = agent.get(&url).call().map_err(|e| match e {
        ureq::Error::HostNotFound => tr("Service de géolocalisation introuvable (pas de connexion internet ?).", "Geolocation service not found (no internet connection?).").to_string(),
        ureq::Error::Timeout(_) => tr("Le service de géolocalisation ne répond pas (délai dépassé).", "The geolocation service does not answer (timed out).").to_string(),
        other => tf!("Requête impossible : {other}", "Request impossible: {other}"),
    })?;
    let status = response.status().as_u16();
    let body = response.body_mut().read_to_string().map_err(|e| tf!("Lecture de la réponse impossible : {e}", "Unable to read the answer: {e}"))?;
    if status == 429 {
        return Err(tr("Trop de demandes au service de géolocalisation : réessayez dans quelques minutes.", "Too many requests to the geolocation service: try again in a few minutes.").into());
    }
    parse_geo(&body)
}

/// Lien OpenStreetMap centré sur les coordonnées.
pub fn map_link(lat: f64, lon: f64) -> String {
    format!("https://www.openstreetmap.org/?mlat={lat:.4}&mlon={lon:.4}#map=10/{lat:.4}/{lon:.4}")
}

/// Présente le résultat : lieu, fuseau horaire, réseau et fournisseur, avec la carte et un lien vers elle.
fn render(geo: &Geo, resolved_from: Option<&str>, own: bool, deep: Option<&signals::Deep>) -> Output {
    let mut rows: Vec<(String, String)> = Vec::new();
    let mut push = |label: &str, value: String| {
        if !value.trim().is_empty() {
            rows.push((label.to_string(), value));
        }
    };
    push(tr("Adresse IP", "IP address"), geo.ip.clone());
    if let Some(name) = resolved_from {
        push(tr("Adresse de", "Address of"), name.to_string());
    }
    if own {
        push(tr("Origine", "Origin"), tr("votre connexion (adresse vue depuis internet)", "your connection (address seen from the internet)").into());
    }
    push(tr("Version", "Version"), geo.kind.clone());
    let country = [geo.flag.as_str(), geo.country.as_str()].iter().filter(|s| !s.is_empty()).copied().collect::<Vec<_>>().join(" ");
    push(tr("Pays", "Country"), if geo.code.is_empty() { country } else { format!("{country} ({})", geo.code) });
    push(tr("Continent", "Continent"), geo.continent.clone());
    if let Some(eu) = geo.eu {
        push(tr("Union européenne", "European Union"), if eu { tr("oui", "yes") } else { tr("non", "no") }.into());
    }
    push(tr("Région", "Region"), geo.region.clone());
    push(tr("Ville (approximative)", "City (approximate)"), geo.city.clone());
    push(tr("Code postal", "Postal code"), geo.postal.clone());
    if let (Some(lat), Some(lon)) = (geo.latitude, geo.longitude) {
        push(tr("Coordonnées", "Coordinates"), format!("{lat:.4}, {lon:.4}"));
        push(tr("Carte", "Map"), map_link(lat, lon));
    }
    if !geo.timezone.is_empty() {
        let time = geo.local_time.get(11..16).map(|t| tf!(", il y est {t}", ", it is {t} there")).unwrap_or_default();
        push(tr("Fuseau horaire", "Time zone"), format!("{} (UTC{}){time}", geo.timezone, geo.utc));
    }
    push(tr("Fournisseur d'accès", "Internet provider"), geo.isp.clone());
    if geo.org != geo.isp {
        push(tr("Organisation", "Organisation"), geo.org.clone());
    }
    if let Some(asn) = geo.asn.filter(|a| *a > 0) {
        push(tr("Réseau (ASN)", "Network (ASN)"), format!("AS{asn}"));
    }
    push(tr("Domaine du fournisseur", "Provider domain"), geo.domain.clone());
    let kind = signals::network_kind(&geo.isp, &geo.org, &geo.domain);
    push(tr("Type de réseau", "Network type"), signals::network_kind_text(&kind));
    if let Some(deep) = deep {
        for (label, value) in signals::deep_rows(&kind, deep, geo) {
            push(&label, value);
        }
    }
    let mut text = String::from(
        tr("Une adresse IP ne donne pas l'adresse d'une personne : la position est celle du point d'accès du fournisseur, en général à l'échelle de la ville ou de la région, et peut être fausse (VPN, réseau mobile, entreprise, adresse déplacée). Données fournies par ipwho.is.", "An IP address does not give a person's address: the position is that of the provider's access point, usually at city or region level, and may be wrong (VPN, mobile network, company, relocated address). Data provided by ipwho.is."),
    );
    text.push_str(tr("\nLe type de réseau se déduit du NOM du réseau : c'est une indication, pas une preuve.", "\nThe network type is deduced from the network NAME: it is an indication, not proof."));
    if deep.is_some() {
        text.push_str(tr(" Être listé n'est pas une condamnation : une adresse partagée ou récemment réattribuée peut l'être à tort ; ne conclure qu'avec d'autres éléments.", " Being listed is not a conviction: a shared or recently reassigned address can be listed wrongly; only conclude with other evidence."));
    } else {
        text.push_str(tr(" Cochez « Analyse approfondie » pour vérifier aussi la sortie Tor, la réputation et une deuxième source.", " Tick “Deep analysis” to also check the Tor exit, reputation and a second source."));
    }
    Output::table(rows).with_text(text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    const SAMPLE: &str = r#"{"ip":"8.8.8.8","success":true,"type":"IPv4","continent":"North America","country":"United States","country_code":"US","region":"California","city":"Mountain View","postal":"94043","latitude":37.3860517,"longitude":-122.0838511,"is_eu":false,"flag":{"emoji":"🇺🇸"},"connection":{"asn":15169,"org":"Google LLC","isp":"Google LLC","domain":"google.com"},"timezone":{"id":"America/Los_Angeles","utc":"-08:00","current_time":"2026-12-22T08:15:00-08:00"}}"#;

    #[test]
    fn a_service_answer_is_read_and_rendered() {
        let geo = parse_geo(SAMPLE).unwrap();
        assert_eq!(geo.city, "Mountain View");
        assert_eq!(geo.asn, Some(15169));
        let out = render(&geo, Some("dns.google"), false, None);
        let value = |label: &str| out.table.iter().find(|e| e.label == label).map(|e| e.value.clone()).unwrap_or_default();
        assert_eq!(value("Pays"), "🇺🇸 United States (US)");
        assert_eq!(value("Coordonnées"), "37.3861, -122.0839");
        assert_eq!(value("Fuseau horaire"), "America/Los_Angeles (UTC-08:00), il y est 08:15");
        assert_eq!(value("Réseau (ASN)"), "AS15169");
        assert_eq!(value("Adresse de"), "dns.google");
        assert!(value("Carte").starts_with("https://www.openstreetmap.org/"));
        assert!(!out.table.iter().any(|e| e.label == "Organisation"), "même valeur que le fournisseur : pas répétée");
        assert!(out.text.contains("pas l'adresse d'une personne"));
    }

    #[test]
    fn the_batch_field_takes_over_and_needs_no_network_without_public_addresses() {
        let out = IpGeolocation.run(&Input::new().with("ip", "8.8.8.8").with("batch", "journal : 192.168.1.5 puis 10.0.0.9")).unwrap();
        assert!(out.text.starts_with("Aucune adresse IP publique trouvée"), "{}", out.text);
        assert!(out.table.iter().any(|e| e.label == "Adresses trouvées" && e.value.starts_with("2 distincte(s)")));
        assert!(IpGeolocation.fields().iter().any(|f| f.id == "batch"));
    }

    #[test]
    fn failures_and_garbage_are_explained() {
        assert!(parse_geo(r#"{"success":false,"message":"Invalid IP address"}"#).unwrap_err().contains("Invalid IP address"));
        assert!(parse_geo("<html>").unwrap_err().contains("illisible"));
        assert!(parse_geo(r#"{"success":true}"#).is_err());
    }

    #[test]
    fn only_public_addresses_are_accepted() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        for private in ["192.168.1.1", "10.0.0.5", "127.0.0.1", "169.254.1.1", "100.64.0.1", "0.0.0.0", "224.0.0.1", "203.0.113.5", "::1", "fe80::1", "fd00::1", "2001:db8::1", "::ffff:10.0.0.1"] {
            assert!(!is_public(ip(private)), "{private}");
        }
        for public in ["8.8.8.8", "1.1.1.1", "2606:4700:4700::1111", "93.184.216.34"] {
            assert!(is_public(ip(public)), "{public}");
        }
        assert!(check_public(ip("192.168.0.1")).unwrap_err().contains("pas une adresse publique"));
    }

    #[test]
    fn targets_are_resolved_or_refused() {
        assert_eq!(resolve_target("").unwrap(), (None, None));
        assert_eq!(resolve_target("8.8.8.8").unwrap(), (Some("8.8.8.8".into()), None));
        assert!(resolve_target("10.0.0.1").is_err());
        assert!(resolve_target("pas un site").is_err());
        assert!(resolve_target("localhost").is_err(), "sans point : refusé avant toute résolution");
        assert!(resolve_target("127.0.0.1").is_err());
    }

    #[test]
    fn the_service_is_queried_by_address_or_for_the_caller() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let mut paths = Vec::new();
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut buffer = [0u8; 2048];
                let n = stream.read(&mut buffer).unwrap();
                let request = String::from_utf8_lossy(&buffer[..n]).to_string();
                paths.push(request.split_whitespace().nth(1).unwrap_or("").to_string());
                let _ = write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{SAMPLE}", SAMPLE.len());
            }
            paths
        });
        let base = format!("http://127.0.0.1:{port}");
        assert_eq!(fetch_geo(&base, Some("8.8.8.8")).unwrap().country, "United States");
        assert_eq!(fetch_geo(&base, None).unwrap().ip, "8.8.8.8");
        assert_eq!(server.join().unwrap(), ["/8.8.8.8", "/"]);
        assert!(fetch_geo("http://127.0.0.1:1", None).is_err());
    }

    #[test]
    fn the_english_rows_keep_the_labels_the_interface_reads() {
        use multitool_core::i18n::{with_lang, Lang};
        let geo = parse_geo(SAMPLE).unwrap();
        let out = with_lang(Lang::En, || render(&geo, Some("dns.google"), false, None));
        let value = |label: &str| out.table.iter().find(|e| e.label == label).map(|e| e.value.clone()).unwrap_or_default();
        assert_eq!(value("Country"), "🇺🇸 United States (US)");
        assert_eq!(value("Coordinates"), "37.3861, -122.0839");
        assert_eq!(value("City (approximate)"), "Mountain View");
        assert_eq!(value("Time zone"), "America/Los_Angeles (UTC-08:00), it is 08:15 there");
        assert_eq!(value("Address of"), "dns.google");
        assert_eq!(value("Network (ASN)"), "AS15169");
        assert!(value("Map").starts_with("https://www.openstreetmap.org/"));
        assert!(out.text.contains("does not give a person's address"), "{}", out.text);
        assert!(out.text.contains("Tick “Deep analysis”"), "{}", out.text);
        let batch = with_lang(Lang::En, || IpGeolocation.run(&Input::new().with("batch", "log: 192.168.1.5 then 10.0.0.9")).unwrap());
        assert!(batch.text.starts_with("No public IP address found"), "{}", batch.text);
        assert!(batch.table.iter().any(|e| e.label == "Addresses found" && e.value.starts_with("2 distinct")), "{:?}", batch.table);
    }
}
