//! « Découverte d'appareils (mDNS / UPnP) » : liste ce qui s'annonce sur le réseau local (imprimantes, TV, enceintes, box, NAS,
//! ordinateurs…) avec deux protocoles d'annonce courants :
//!
//! - **mDNS / DNS-SD** (Bonjour, Avahi) : `224.0.0.251:5353`, ce que parlent les produits Apple, Google Cast, les imprimantes, Linux ;
//! - **UPnP / SSDP** : `239.255.255.250:1900`, ce que parlent les box, TV, lecteurs DLNA, certains NAS.
//!
//! Seules des demandes standard sont émises (aucune connexion vers les services trouvés). Seule exception : la fiche XML des
//! appareils UPnP est lue, et uniquement sur la machine qui a répondu, à une adresse locale (voir `ssdp.rs`).
//!
//! - `dns.rs`   : messages mDNS (écriture des questions, lecture des réponses) ;
//! - `mdns.rs`  : le déroulement de la découverte (types de service, instances, compléments) ;
//! - `ssdp.rs`  : les appels `M-SEARCH`, le regroupement par appareil et la lecture des fiches ;
//! - `net.rs`   : une prise UDP par carte réseau, l'envoi multicast et l'écoute ;
//! - `names.rs` : les libellés français des types de service et d'appareil.

mod dns;
mod mdns;
mod names;
mod net;
mod ssdp;

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use multitool_core::i18n::tr;
use multitool_core::tf;
use multitool_core::{Field, Grid, Input, Output, Registry, Utility, UtilityError, UtilityInfo};
use serde_json::json;

pub fn register(registry: &mut Registry) {
    registry.register(Box::new(ServiceDiscovery));
}

pub struct ServiceDiscovery;

impl Utility for ServiceDiscovery {
    fn info(&self) -> UtilityInfo {
        UtilityInfo::new(
            "service_discovery",
            tr("Découverte d'appareils (mDNS / UPnP)", "Device discovery (mDNS / UPnP)"),
            tr("Liste les appareils qui s'annoncent sur le réseau local : imprimantes, TV, enceintes, box, NAS, ordinateurs. Utilise mDNS (Bonjour, Avahi) et UPnP, sans ouvrir de connexion vers eux.", "Lists the devices that announce themselves on the local network: printers, TVs, speakers, routers, NAS, computers. Uses mDNS (Bonjour, Avahi) and UPnP, without opening any connection to them."),
            "Réseau",
        ).watchable()
        .order(126)
    }

    fn fields(&self) -> Vec<Field> {
        vec![
            Field::select(
                "method",
                tr("Protocoles à interroger", "Protocols to query"),
                &[("both", tr("mDNS et UPnP (recommandé)", "mDNS and UPnP (recommended)")), ("mdns", tr("mDNS seulement (Bonjour, Avahi : Apple, Google Cast, imprimantes)", "mDNS only (Bonjour, Avahi: Apple, Google Cast, printers)")), ("upnp", tr("UPnP seulement (box, TV, DLNA, NAS)", "UPnP only (routers, TVs, DLNA, NAS)"))],
            )
            .default_value(json!("both")),
            Field::number("duration", tr("Durée d'écoute (secondes)", "Listening time (seconds)")).optional().range(1.0, 15.0).default_value(json!(4)),
            Field::checkbox("describe", tr("Lire la fiche des appareils UPnP (nom, fabricant, modèle)", "Read the UPnP devices' description (name, manufacturer, model)")).default_value(json!(true)),
        ]
    }

    fn run(&self, input: &Input) -> Result<Output, UtilityError> {
        // Les adresses de destination peuvent être remplacées pour les essais (faux appareils sur la machine).
        let overridden = |name: &str| std::env::var(name).ok().and_then(|v| v.parse::<SocketAddr>().ok());
        run_with(input, overridden("MULTITOOL_MDNS_ADDR"), overridden("MULTITOOL_SSDP_ADDR"))
    }
}

fn run_with(input: &Input, mdns_test: Option<SocketAddr>, ssdp_test: Option<SocketAddr>) -> Result<Output, UtilityError> {
    let method = input.string("method");
    let (want_mdns, want_upnp) = match method.trim() {
        "mdns" => (true, false),
        "upnp" => (false, true),
        _ => (true, true),
    };
    let seconds = match input.number("duration") {
        Some(s) if (1.0..=15.0).contains(&s) => s,
        Some(_) => return Err(UtilityError::InvalidInput(tr("La durée d'écoute doit être comprise entre 1 et 15 secondes (4 par défaut).", "The listening time must be between 1 and 15 seconds (4 by default).").into())),
        None => 4.0,
    };
    let duration = Duration::from_millis((seconds * 1000.0) as u64);
    let describe = input.bool("describe");

    // Prises ouvertes avant de commencer : une carte réseau absente se dit tout de suite.
    let mdns_endpoints = if want_mdns { Some(net::endpoints(255, mdns_test.is_some())) } else { None };
    let ssdp_endpoints = if want_upnp { Some(net::endpoints(2, ssdp_test.is_some())) } else { None };
    let mdns_dest = mdns_test.unwrap_or_else(|| mdns::GROUP.parse().expect("adresse mDNS valide"));
    let ssdp_dest = ssdp_test.unwrap_or_else(|| ssdp::GROUP.parse().expect("adresse SSDP valide"));

    let (mdns_result, ssdp_result) = std::thread::scope(|scope| {
        let mdns_task = mdns_endpoints.as_ref().map(|endpoints| {
            scope.spawn(move || match endpoints {
                Ok(list) => mdns::scan(list, mdns_dest, duration),
                Err(why) => Err(why.clone()),
            })
        });
        let ssdp_task = ssdp_endpoints.as_ref().map(|endpoints| {
            scope.spawn(move || match endpoints {
                Ok(list) => ssdp::scan(list, ssdp_dest, duration, describe),
                Err(why) => Err(why.clone()),
            })
        });
        (mdns_task.map(|t| t.join().unwrap_or_else(|_| Err(tr("erreur interne", "internal error").into()))), ssdp_task.map(|t| t.join().unwrap_or_else(|_| Err(tr("erreur interne", "internal error").into()))))
    });

    // Tout échoue → erreur ; un protocole en échec parmi deux → on le dit et on garde l'autre.
    let mut problems = Vec::new();
    let mdns_found = match mdns_result {
        Some(Ok(found)) => Some(found),
        Some(Err(why)) => {
            problems.push(tf!("mDNS : {why}", "mDNS: {why}"));
            None
        }
        None => None,
    };
    let ssdp_found = match ssdp_result {
        Some(Ok(found)) => Some(found),
        Some(Err(why)) => {
            problems.push(tf!("UPnP : {why}", "UPnP: {why}"));
            None
        }
        None => None,
    };
    if mdns_found.is_none() && ssdp_found.is_none() {
        return Err(UtilityError::Failed(problems.join(tr(" ; ", "; "))));
    }
    let mut interfaces: Vec<String> = Vec::new();
    for endpoints in [&mdns_endpoints, &ssdp_endpoints].into_iter().flatten().flatten() {
        for endpoint in endpoints {
            if !interfaces.contains(&endpoint.name) {
                interfaces.push(endpoint.name.clone());
            }
        }
    }
    Ok(report(mdns_found.as_ref(), ssdp_found.as_ref(), &interfaces, seconds, &problems))
}

/// Rangée du tableau : clé de tri (l'adresse), puis les colonnes affichées : adresse, nom, type, détails, port, protocole.
struct Row {
    sort: (u8, Option<IpAddr>),
    cells: [String; 6],
}

/// Adresses à afficher : les IPv4 (3 au plus), avec « + IPv6 » s'il y en a aussi ; à défaut d'IPv4, la première IPv6.
fn address_text(addresses: &[IpAddr]) -> String {
    let v4: Vec<String> = addresses.iter().filter(|ip| ip.is_ipv4()).map(IpAddr::to_string).collect();
    let has_v6 = addresses.iter().any(IpAddr::is_ipv6);
    if v4.is_empty() {
        return addresses.first().map(IpAddr::to_string).unwrap_or_default();
    }
    let mut text = v4.iter().take(3).cloned().collect::<Vec<_>>().join(", ");
    if v4.len() > 3 {
        text.push_str(" …");
    }
    if has_v6 {
        text.push_str(tr(" (+ IPv6)", " (+ IPv6)"));
    }
    text
}

fn sort_key(addresses: &[IpAddr]) -> (u8, Option<IpAddr>) {
    match addresses.first() {
        Some(ip) => (0, Some(*ip)),
        None => (1, None),
    }
}

/// Texte « Modèle : … ; Fabricant : … » tiré des informations (TXT) d'un service mDNS.
fn txt_details(host: Option<&str>, txt: &[(String, String)]) -> String {
    let find = |keys: &[&str]| keys.iter().find_map(|k| txt.iter().find(|(key, value)| key == k && !value.trim().is_empty()).map(|(_, v)| v.trim().to_string()));
    let mut parts: Vec<String> = Vec::new();
    if let Some(model) = find(&["ty", "product", "model", "md", "usb_mdl", "mdl", "rmodel", "am"]) {
        parts.push(tf!("Modèle : {}", "Model: {}", model.trim_matches(|c| c == '(' || c == ')')));
    }
    if let Some(maker) = find(&["usb_mfg", "mfg", "manufacturer", "make"]) {
        parts.push(tf!("Fabricant : {maker}", "Manufacturer: {maker}"));
    }
    if let Some(name) = find(&["fn", "friendlyname"]) {
        parts.push(tf!("Nom : {name}", "Name: {name}"));
    }
    if let Some(version) = find(&["fv", "fw", "firmware", "ver", "version", "srcvers"]) {
        parts.push(tf!("Version : {version}", "Version: {version}"));
    }
    if let Some(url) = find(&["adminurl", "url"]).filter(|u| u.chars().count() <= 32) {
        parts.push(tf!("Page : {url}", "Page: {url}"));
    }
    if parts.is_empty() {
        // Rien de reconnu : quelques entrées courtes, sans les longues valeurs chiffrées ou hexadécimales.
        let generic: Vec<String> = txt.iter().filter(|(_, v)| !v.is_empty() && v.chars().count() <= 40).take(3).map(|(k, v)| format!("{k}={v}")).collect();
        parts.extend(generic);
    }
    if let Some(host) = host {
        parts.push(tf!("Hôte : {host}", "Host: {host}"));
    }
    parts.join(tr(" ; ", "; "))
}

fn port_of(location: &str) -> String {
    let authority = location.strip_prefix("http://").and_then(|rest| rest.split('/').next()).unwrap_or("");
    authority.rsplit_once(':').map(|(_, port)| port.to_string()).filter(|port| !port.is_empty() && port.chars().all(|c| c.is_ascii_digit())).unwrap_or_else(|| "—".to_string())
}

fn upnp_row(device: &ssdp::Device) -> Row {
    let description = device.description.as_ref();
    let name = description.and_then(|d| d.friendly_name.clone()).or_else(|| (!device.server.is_empty()).then(|| device.server.clone())).or_else(|| device.uuid.clone()).unwrap_or_else(|| tr("(sans nom)", "(no name)").to_string());
    let kind = description
        .and_then(|d| d.device_type.as_deref())
        .and_then(names::device_label)
        .or_else(|| device.kinds.iter().filter_map(|k| names::device_label(k)).find(|label| label != tr("Appareil UPnP", "UPnP device")))
        .unwrap_or_else(|| tr("Appareil UPnP", "UPnP device").to_string());
    let mut parts: Vec<String> = Vec::new();
    if let Some(d) = description {
        if let Some(maker) = &d.manufacturer {
            parts.push(tf!("Fabricant : {maker}", "Manufacturer: {maker}"));
        }
        let model: Vec<&str> = [d.model_name.as_deref(), d.model_number.as_deref()].into_iter().flatten().collect();
        if !model.is_empty() {
            parts.push(tf!("Modèle : {}", "Model: {}", model.join(" ")));
        }
        if let Some(text) = &d.model_description {
            if d.model_name.as_deref() != Some(text.as_str()) {
                parts.push(text.clone());
            }
        }
        if let Some(url) = d.presentation_url.as_ref().filter(|u| u.chars().count() <= 32) {
            parts.push(tf!("Page : {url}", "Page: {url}"));
        }
    }
    let addresses = [device.source];
    Row {
        sort: sort_key(&addresses),
        cells: [address_text(&addresses), name, kind, parts.join(tr(" ; ", "; ")), device.location.as_deref().map(port_of).unwrap_or_else(|| "—".into()), "UPnP".to_string()],
    }
}

fn mdns_row(service: &mdns::Service) -> Row {
    Row {
        sort: sort_key(&service.addresses),
        cells: [
            address_text(&service.addresses),
            service.name.clone(),
            names::service_label(&service.kind),
            txt_details(service.host.as_deref(), &service.txt),
            service.port.map(|p| p.to_string()).unwrap_or_else(|| "—".to_string()),
            "mDNS".to_string(),
        ],
    }
}

/// Assemble le tableau et le résumé (sans réseau : testable avec des résultats fabriqués).
fn report(mdns: Option<&mdns::Found>, upnp: Option<&ssdp::Found>, interfaces: &[String], seconds: f64, problems: &[String]) -> Output {
    let mut rows: Vec<Row> = Vec::new();
    if let Some(found) = mdns {
        rows.extend(found.services.iter().map(mdns_row));
    }
    if let Some(found) = upnp {
        rows.extend(found.devices.iter().map(upnp_row));
    }
    rows.sort_by(|a, b| a.sort.cmp(&b.sort).then_with(|| a.cells[2].cmp(&b.cells[2])).then_with(|| a.cells[1].cmp(&b.cells[1])));

    let mut machines: Vec<IpAddr> = Vec::new();
    let mut add_machine = |ip: Option<&IpAddr>| {
        if let Some(ip) = ip {
            if !machines.contains(ip) {
                machines.push(*ip);
            }
        }
    };
    if let Some(found) = mdns {
        found.services.iter().for_each(|s| add_machine(s.addresses.first()));
    }
    if let Some(found) = upnp {
        found.devices.iter().for_each(|d| add_machine(Some(&d.source)));
    }

    let mut summary: Vec<(String, String)> = Vec::new();
    if let Some(found) = mdns {
        let count = found.services.len();
        summary.push((
            tr("Services mDNS (Bonjour, Avahi)", "mDNS services (Bonjour, Avahi)").into(),
            if count == 0 { tr("aucun", "none").to_string() } else { tf!("{count} service{} de {} type{}", "{count} service{} of {} type{}", if count > 1 { "s" } else { "" }, found.types, if found.types > 1 { "s" } else { "" }) },
        ));
    }
    if let Some(found) = upnp {
        let count = found.devices.len();
        summary.push((tr("Appareils UPnP (SSDP)", "UPnP devices (SSDP)").into(), if count == 0 { tr("aucun", "none").to_string() } else { tf!("{count} appareil{}", "{count} device{}", if count > 1 { "s" } else { "" }) }));
    }
    summary.push((tr("Machines distinctes", "Distinct machines").into(), machines.len().to_string()));
    if !interfaces.is_empty() {
        summary.push((tr("Cartes réseau interrogées", "Network cards queried").into(), interfaces.join(", ")));
    }
    summary.push((tr("Durée d'écoute", "Listening time").into(), tf!("{} s au plus", "{} s at most", seconds.round() as u64)));

    let mut grid = Grid::new(&[tr("Adresse", "Address"), tr("Nom", "Name"), tr("Type", "Type"), tr("Détails", "Details"), tr("Port", "Port"), tr("Protocole", "Protocol")]);
    for row in &rows {
        grid.push(row.cells.to_vec());
    }

    let mut notes: Vec<String> = Vec::new();
    for problem in problems {
        notes.push(tf!("Un protocole n'a pas pu être interrogé — {problem}.", "A protocol could not be queried — {problem}."));
    }
    if rows.is_empty() {
        notes.push(tr("Aucun appareil ne s'est annoncé. Causes fréquentes : la machine n'est pas sur le même réseau que les appareils (réseau invité, autre VLAN, VPN actif), le Wi-Fi isole les clients entre eux, un pare-feu bloque les réponses UDP, ou les appareils sont éteints ou en veille. Relancez en allongeant la durée d'écoute.", "No device announced itself. Common causes: the machine is not on the same network as the devices (guest network, other VLAN, active VPN), the Wi-Fi isolates clients from each other, a firewall blocks the UDP replies, or the devices are off or asleep. Run again with a longer listening time.").to_string());
    } else {
        notes.push(tr("Seuls les appareils du réseau local répondent : ces annonces ne traversent pas les routeurs. Un appareil absent est peut-être éteint, en veille ou sur un autre réseau. Aucune connexion n'est ouverte vers les services trouvés.", "Only devices on the local network answer: these announcements do not cross routers. A missing device may be off, asleep or on another network. No connection is opened to the services found.").to_string());
    }
    Output::table(summary).with_grid(grid).with_text(notes.join("\n"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::{Ipv4Addr, TcpListener, UdpSocket};

    fn input(method: &str, duration: Option<f64>) -> Input {
        let mut input = Input::new().with("method", method).with("describe", true);
        if let Some(d) = duration {
            input = input.with("duration", d);
        }
        input
    }

    fn cell(output: &Output, row: usize, col: usize) -> String {
        output.grid.as_ref().unwrap().rows[row][col].clone()
    }

    #[test]
    fn the_report_merges_both_protocols_sorted_by_address_and_counts_machines() {
        let mdns_found = mdns::Found {
            types: 2,
            services: vec![
                mdns::Service { name: "Bureau".into(), kind: "_ipp._tcp".into(), host: Some("imprimante.local".into()), addresses: vec!["192.168.1.55".parse().unwrap()], port: Some(631), txt: vec![("ty".into(), "HP LaserJet".into()), ("usb_mfg".into(), "HP".into())] },
                mdns::Service { name: "NAS".into(), kind: "_smb._tcp".into(), host: None, addresses: vec!["192.168.1.9".parse().unwrap(), "fe80::1".parse().unwrap()], port: Some(445), txt: vec![] },
                mdns::Service { name: "Fantôme".into(), kind: "_zzz._tcp".into(), host: None, addresses: vec![], port: None, txt: vec![("k".into(), "v".into())] },
            ],
        };
        let upnp_found = ssdp::Found {
            devices: vec![ssdp::Device {
                source: "192.168.1.1".parse().unwrap(),
                location: Some("http://192.168.1.1:5000/rootDesc.xml".into()),
                server: "Linux UPnP/1.0".into(),
                uuid: Some("abc".into()),
                kinds: ["upnp:rootdevice".to_string()].into_iter().collect(),
                description: ssdp::parse_description("<root><device><deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType><friendlyName>Livebox</friendlyName><manufacturer>Sagemcom</manufacturer><modelName>Livebox 6</modelName></device></root>"),
            }],
        };
        let output = report(Some(&mdns_found), Some(&upnp_found), &["Ethernet (192.168.1.20)".to_string()], 4.0, &[]);
        let grid = output.grid.as_ref().unwrap();
        assert_eq!(grid.rows.len(), 4);
        // Trié par adresse : box (.1), NAS (.9), imprimante (.55), puis sans adresse.
        let order: Vec<String> = (0..4).map(|i| cell(&output, i, 1)).collect();
        assert_eq!(order, vec!["Livebox", "NAS", "Bureau", "Fantôme"]);
        assert_eq!(cell(&output, 0, 5), "UPnP");
        assert_eq!(cell(&output, 0, 2), "Routeur / box (passerelle Internet)");
        assert_eq!(cell(&output, 0, 4), "5000");
        assert!(cell(&output, 0, 3).contains("Fabricant : Sagemcom"));
        assert_eq!(cell(&output, 2, 2), "Imprimante (IPP)");
        assert_eq!(cell(&output, 2, 4), "631");
        assert!(cell(&output, 2, 3).contains("Modèle : HP LaserJet") && cell(&output, 2, 3).contains("Hôte : imprimante.local"));
        assert_eq!(cell(&output, 1, 0), "192.168.1.9 (+ IPv6)");
        assert_eq!(cell(&output, 3, 0), "");
        assert_eq!(cell(&output, 3, 2), "Service zzz (TCP)");
        let summary: std::collections::HashMap<_, _> = output.table.iter().map(|e| (e.label.as_str(), e.value.as_str())).collect();
        assert_eq!(summary["Services mDNS (Bonjour, Avahi)"], "3 services de 2 types");
        assert_eq!(summary["Appareils UPnP (SSDP)"], "1 appareil");
        assert_eq!(summary["Machines distinctes"], "3"); // .1, .9, .55 ; le fantôme n'a pas d'adresse
        assert!(output.text.contains("Aucune connexion n'est ouverte"));
    }

    #[test]
    fn an_empty_result_explains_why_and_a_failed_protocol_is_said() {
        let none = mdns::Found { types: 0, services: vec![] };
        let output = report(Some(&none), None, &[], 4.0, &["UPnP : envoi impossible".to_string()]);
        assert_eq!(output.grid.as_ref().unwrap().rows.len(), 0);
        assert!(output.text.contains("Aucun appareil ne s'est annoncé") && output.text.contains("réseau invité"));
        assert!(output.text.contains("UPnP : envoi impossible"));
    }

    #[test]
    fn details_prefer_known_keys_and_skip_long_encoded_values() {
        let txt = vec![("pk".to_string(), "a".repeat(64)), ("fv".to_string(), "1.2.3".to_string()), ("model".to_string(), "Chromecast".to_string())];
        assert_eq!(txt_details(None, &txt), "Modèle : Chromecast ; Version : 1.2.3");
        let unknown = vec![("pk".to_string(), "a".repeat(64)), ("x".to_string(), "1".to_string()), ("y".to_string(), String::new())];
        assert_eq!(txt_details(Some("h.local"), &unknown), "x=1 ; Hôte : h.local");
        assert_eq!(port_of("http://192.168.1.1:49152/d.xml"), "49152");
        assert_eq!(port_of("http://192.168.1.1/d.xml"), "—");
        let v4: IpAddr = "10.0.0.1".parse().unwrap();
        let v6: IpAddr = "fe80::1".parse().unwrap();
        assert_eq!(address_text(&[v4, v6]), "10.0.0.1 (+ IPv6)");
        assert_eq!(address_text(&[v6]), "fe80::1");
        assert_eq!(address_text(&[]), "");
    }

    #[test]
    fn bad_settings_are_refused_before_anything_is_sent() {
        for d in [0.0, 0.5, 16.0, 100.0] {
            let error = run_with(&input("both", Some(d)), None, None).unwrap_err();
            assert!(matches!(error, UtilityError::InvalidInput(_)), "{d}");
        }
    }

    /// Un faux réseau : un appareil mDNS, une box UPnP (réponse SSDP + fiche HTTP) sur la machine locale.
    #[test]
    fn a_whole_run_lists_the_fake_printer_and_the_fake_router() {
        use dns::testing::*;
        let xml: &'static str = "<root><device><deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType><friendlyName>Box du salon</friendlyName><manufacturer>Acme</manufacturer><modelName>B1</modelName></device></root>";
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let http_port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buffer = [0u8; 1024];
                let _ = stream.read(&mut buffer);
                let _ = stream.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{xml}", xml.len()).as_bytes());
            }
        });
        let ssdp_socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        ssdp_socket.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let ssdp_addr = ssdp_socket.local_addr().unwrap();
        std::thread::spawn(move || {
            let mut buffer = [0u8; 1500];
            while let Ok((_, from)) = ssdp_socket.recv_from(&mut buffer) {
                let reply = format!("HTTP/1.1 200 OK\r\nLOCATION: http://127.0.0.1:{http_port}/d.xml\r\nSERVER: Test UPnP/1.0\r\nST: upnp:rootdevice\r\nUSN: uuid:box::upnp:rootdevice\r\n\r\n");
                let _ = ssdp_socket.send_to(reply.as_bytes(), from);
            }
        });
        let mdns_socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        mdns_socket.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mdns_addr = mdns_socket.local_addr().unwrap();
        std::thread::spawn(move || {
            let mut buffer = [0u8; 1500];
            while let Ok((n, from)) = mdns_socket.recv_from(&mut buffer) {
                for (name, _) in questions(&buffer[..n]) {
                    let answer = match name.as_str() {
                        "_services._dns-sd._udp.local" => response(&[Rr::Ptr("_services._dns-sd._udp.local", "_ipp._tcp.local")], &[]),
                        "_ipp._tcp.local" => response(&[Rr::Ptr("_ipp._tcp.local", "Imprimante couloir._ipp._tcp.local")], &[Rr::Srv("Imprimante couloir._ipp._tcp.local", 631, "hp.local"), Rr::Txt("Imprimante couloir._ipp._tcp.local", &["ty=Officejet"]), Rr::A("hp.local", [192, 168, 1, 77])]),
                        _ => continue,
                    };
                    let _ = mdns_socket.send_to(&answer, from);
                }
            }
        });
        let started = std::time::Instant::now();
        let output = run_with(&input("both", Some(6.0)), Some(mdns_addr), Some(ssdp_addr)).unwrap();
        assert!(started.elapsed() < Duration::from_secs(6), "doit s'arrêter dès que tout est reçu : {:?}", started.elapsed());
        let grid = output.grid.as_ref().unwrap();
        assert_eq!(grid.rows.len(), 2, "{:?}", grid.rows);
        let names: Vec<String> = (0..2).map(|i| cell(&output, i, 1)).collect();
        assert!(names.contains(&"Box du salon".to_string()) && names.contains(&"Imprimante couloir".to_string()), "{names:?}");
        let printer = (0..2).find(|i| cell(&output, *i, 1) == "Imprimante couloir").unwrap();
        assert_eq!(cell(&output, printer, 0), "192.168.1.77");
        assert!(cell(&output, printer, 3).contains("Modèle : Officejet"));
        let router = 1 - printer;
        assert_eq!(cell(&output, router, 2), "Routeur / box (passerelle Internet)");
        assert_eq!(cell(&output, router, 0), "127.0.0.1");
        assert!(cell(&output, router, 3).contains("Fabricant : Acme"));
        // Un seul protocole demandé : l'autre n'apparaît pas.
        let only = run_with(&input("mdns", Some(3.0)), Some(mdns_addr), None).unwrap();
        assert_eq!(only.grid.as_ref().unwrap().rows.len(), 1);
        assert!(!only.table.iter().any(|e| e.label.contains("UPnP")));
        let _ = Ipv4Addr::LOCALHOST;
    }
}
