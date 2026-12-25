//! « Informations sur ma connexion » : cartes réseau, passerelle, serveurs DNS, adresse publique.
//! Options : type de NAT vu par des serveurs STUN (`nat.rs`) et MTU du chemin (`mtu.rs`).

mod mtu;
mod nat;

use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use multitool_core::i18n::tr;
use multitool_core::tf;
use multitool_core::{Field, Grid, Input, Output, Utility, UtilityError, UtilityInfo};
use serde_json::json;

use multitool_core::command_text;

pub struct ConnectionInfo;

impl Utility for ConnectionInfo {
    fn info(&self) -> UtilityInfo {
        UtilityInfo::new(
            "connection_info",
            tr("Informations sur ma connexion", "My connection information"),
            tr("Affiche vos cartes réseau (Wi-Fi, filaire, VPN), votre passerelle, vos serveurs DNS, l'IPv6 et votre adresse IP publique avec son fournisseur d'accès.", "Shows your network cards (Wi-Fi, wired, VPN), your gateway, your DNS servers, IPv6 and your public IP address with its internet provider."),
            "Réseau",
        ).watchable().order(10)
    }

    fn fields(&self) -> Vec<Field> {
        vec![
            Field::checkbox(
            "public_ip",
            tr("Chercher mon adresse publique et mon fournisseur (contacte api.ipify.org et ipwho.is)", "Look up my public address and provider (contacts api.ipify.org and ipwho.is)"),
        )
        .default_value(json!(true)),
            Field::checkbox("nat", tr("Déterminer le type de NAT (envoie des requêtes UDP à des serveurs STUN publics : stun.l.google.com et stun.cloudflare.com)", "Determine the NAT type (sends UDP requests to public STUN servers: stun.l.google.com and stun.cloudflare.com)")),
            Field::checkbox("mtu", tr("Mesurer la MTU du chemin vers internet (taille maximale des paquets ; une dizaine de ping, avec la commande `ping` du système)", "Measure the path MTU to the internet (maximum packet size; about ten pings, with the system `ping` command)")),
            Field::text("mtu_target", tr("Machine visée par la mesure de MTU", "Machine targeted by the MTU measurement")).default_value(json!("1.1.1.1")).placeholder(tr("1.1.1.1 ou www.exemple.com", "1.1.1.1 or www.example.com")).optional(),
        ]
    }

    fn run(&self, input: &Input) -> Result<Output, UtilityError> {
        let mut grid = Grid::new(&[tr("Carte", "Card"), tr("Adresse IP", "IP address"), tr("Masque", "Mask"), tr("Type", "Type"), tr("Nature", "Kind")]);
        let mut interfaces = if_addrs::get_if_addrs().unwrap_or_default();
        interfaces.sort_by(|a, b| a.name.cmp(&b.name));
        for interface in &interfaces {
            let (ip, mask) = match &interface.addr {
                if_addrs::IfAddr::V4(v4) => (v4.ip.to_string(), v4.netmask.to_string()),
                if_addrs::IfAddr::V6(v6) => (v6.ip.to_string(), v6.netmask.to_string()),
            };
            grid.push(vec![
                interface.name.clone(),
                ip,
                mask,
                kind_of(&interface.addr).to_string(),
                nature_of(&interface.name).to_string(),
            ]);
        }

        let gateway = default_gateway().map_or(tr("introuvable", "not found").to_string(), |ip| ip.to_string());
        let dns = dns_servers();
        let dns_text = if dns.is_empty() {
            tr("introuvables", "not found").to_string()
        } else {
            dns.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ")
        };
        let mut rows = vec![
            (tr("Nom de la machine", "Machine name"), machine_name()),
            (tr("Passerelle (box ou routeur)", "Gateway (router)"), gateway),
            (tr("Serveurs DNS", "DNS servers"), dns_text),
            ("IPv6", ipv6_summary(&interfaces)),
        ];
        if let Some(vpn) = vpn_summary(&interfaces) {
            rows.push((tr("VPN / tunnel", "VPN / tunnel"), vpn));
        }
        if input.bool("public_ip") {
            let ip = public_ip();
            rows.push((tr("Adresse publique", "Public address"), ip.clone()));
            if ip.parse::<IpAddr>().is_ok() {
                rows.extend(provider_rows(&ip));
            }
        }
        let mut notes = Vec::new();
        let mut rows: Vec<(String, String)> = rows.into_iter().map(|(k, v)| (k.to_string(), v)).collect();
        if input.bool("nat") {
            let public = rows.iter().find(|(k, _)| k == tr("Adresse publique", "Public address")).map(|(_, v)| v.clone());
            let (nat_rows, note) = nat::describe(&nat::probe(&nat::servers()), public.as_deref());
            rows.extend(nat_rows);
            notes.push(note);
        }
        if input.bool("mtu") {
            let target = input.string("mtu_target");
            let target = if target.trim().is_empty() { "1.1.1.1" } else { target.trim() };
            let (mtu_rows, note) = describe_mtu(target);
            rows.extend(mtu_rows);
            notes.extend(note);
        }
        let output = Output::table(rows).with_grid(grid);
        Ok(if notes.is_empty() { output } else { output.with_text(notes.join("\n\n")) })
    }
}

/// Lignes du tableau (et conseil éventuel) pour la mesure de MTU vers `target`.
fn describe_mtu(target: &str) -> (Vec<(String, String)>, Option<String>) {
    if !valid_target(target) {
        return (vec![(tr("MTU du chemin", "Path MTU").into(), tf!("« {target} » n'est pas un nom de machine ou une adresse valide", "“{target}” is not a valid machine name or address"))], None);
    }
    let label = tf!("MTU du chemin vers {target}", "Path MTU to {target}");
    match mtu::measure(target) {
        Err(e) => (vec![(label, tf!("mesure impossible : {e}", "measurement impossible: {e}"))], None),
        Ok(mtu::Found::Silent) => (vec![(label, tr("mesure impossible : la machine visée ne répond pas au ping (ICMP filtré ?). Essayez une autre cible.", "measurement impossible: the targeted machine does not answer ping (ICMP filtered?). Try another target.").into())], None),
        Ok(mtu::Found::TooSmall) => (vec![(label, tr("inférieure à 100 octets, ou paquets trop gros jamais refusés proprement : mesure non concluante", "below 100 bytes, or oversized packets never cleanly refused: inconclusive measurement").into())], None),
        Ok(mtu::Found::Mtu { bytes, limited }) => {
            let value = if limited { tf!("{bytes} octets : {}", "{bytes} bytes: {}", mtu::explain(bytes)) } else { tf!("{bytes} octets ou plus : aucune limitation constatée jusqu'à la taille standard d'Ethernet", "{bytes} bytes or more: no limitation found up to the standard Ethernet size") };
            let rows = vec![(label, value), (tr("Taille maximale utile (MSS TCP IPv4)", "Maximum useful size (TCP MSS IPv4)").into(), tf!("{} octets", "{} bytes", bytes.saturating_sub(40)))];
            let note = (limited && bytes < 1500).then(|| tf!("MTU : si des sites chargent à moitié ou si un VPN est lent, réglez la MTU de la carte réseau, du VPN ou du routeur à {bytes} (ou activez le « MSS clamping » du routeur). Les routeurs qui jettent les paquets trop gros sans le dire (« trou noir ») sont la cause classique de pages qui ne s'affichent pas.", "MTU: if sites load only halfway or a VPN is slow, set the MTU of the network card, the VPN or the router to {bytes} (or enable the router's “MSS clamping”). Routers that drop oversized packets without saying so (a “black hole”) are the classic cause of pages that do not display."));
            (rows, note)
        }
    }
}

/// Nom de machine ou adresse acceptable en argument de `ping` (pas d'option déguisée, pas d'espace).
fn valid_target(t: &str) -> bool {
    !t.is_empty() && t.len() <= 253 && !t.starts_with('-') && t.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '_'))
}

/// Nature d'une adresse (boucle locale, liaison locale, privée, publique…).
fn kind_of(addr: &if_addrs::IfAddr) -> &'static str {
    match addr.ip() {
        IpAddr::V4(ip) if ip.is_loopback() => tr("Boucle locale", "Loopback"),
        IpAddr::V4(ip) if ip.is_link_local() => tr("Adresse automatique (APIPA)", "Automatic address (APIPA)"),
        IpAddr::V4(ip) if ip.is_private() => tr("IPv4 privée", "Private IPv4"),
        IpAddr::V4(_) => tr("IPv4 publique", "Public IPv4"),
        IpAddr::V6(ip) if ip.is_loopback() => tr("Boucle locale", "Loopback"),
        IpAddr::V6(ip) if (ip.segments()[0] & 0xffc0) == 0xfe80 => tr("IPv6 locale au lien", "Link-local IPv6"),
        IpAddr::V6(_) => "IPv6",
    }
}

/// Devine la nature d'une carte d'après son nom (Linux, Windows et macOS).
fn nature_of(name: &str) -> &'static str {
    let n = name.to_lowercase();
    let starts = |prefixes: &[&str]| prefixes.iter().any(|p| n.starts_with(p));
    if n == "lo" || n.starts_with("loopback") || n.contains("pseudo-interface") {
        tr("Boucle locale", "Loopback")
    } else if starts(&["tun", "tap", "wg", "ppp", "utun", "nordlynx", "tailscale", "zt", "proton"])
        || n.contains("vpn")
        || n.contains("wireguard")
    {
        tr("VPN / tunnel", "VPN / tunnel")
    } else if starts(&["docker", "br-", "veth", "virbr", "vmnet", "vboxnet", "vethernet", "hyper-v"]) {
        tr("Virtuelle", "Virtual")
    } else if starts(&["wl", "wlan", "wi-fi", "wifi", "ath", "en1"]) || n.contains("wireless") {
        "Wi-Fi"
    } else if starts(&["eth", "en", "em", "ethernet", "local area"]) {
        tr("Filaire (Ethernet)", "Wired (Ethernet)")
    } else {
        tr("Autre", "Other")
    }
}

/// État d'IPv6 : adresse globale disponible, locale uniquement, ou absente.
fn ipv6_summary(interfaces: &[if_addrs::Interface]) -> String {
    let global = interfaces.iter().any(|i| match &i.addr {
        if_addrs::IfAddr::V6(v6) => {
            let s = v6.ip.segments();
            !v6.ip.is_loopback() && (s[0] & 0xffc0) != 0xfe80 && (s[0] & 0xfe00) != 0xfc00
        }
        _ => false,
    });
    if global {
        tr("disponible (adresse globale présente)", "available (global address present)").into()
    } else if interfaces.iter().any(|i| matches!(i.addr, if_addrs::IfAddr::V6(_))) {
        tr("locale uniquement (pas d'accès IPv6 vers internet)", "local only (no IPv6 access to the internet)").into()
    } else {
        tr("absente", "absent").into()
    }
}

/// Indique qu'un VPN est probablement actif d'après les cartes réseau de type tunnel.
pub(crate) fn vpn_summary(interfaces: &[if_addrs::Interface]) -> Option<String> {
    let mut names: Vec<&str> = interfaces
        .iter()
        .filter(|i| nature_of(&i.name) == "VPN / tunnel")
        .map(|i| i.name.as_str())
        .collect();
    names.sort_unstable();
    names.dedup();
    (!names.is_empty()).then(|| tf!("probablement actif (carte {})", "probably active (card {})", names.join(", ")))
}

/// Interroge ipwho.is pour le fournisseur d'accès, l'ASN et la localisation approximative.
fn provider_rows(ip: &str) -> Vec<(&'static str, String)> {
    let config = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(6)))
        .build();
    let agent = ureq::Agent::new_with_config(config);
    let body = agent
        .get(&format!("https://ipwho.is/{ip}"))
        .call()
        .ok()
        .and_then(|mut r| r.body_mut().read_to_string().ok());
    match body.as_deref().and_then(parse_provider) {
        Some(rows) => rows,
        None => vec![(tr("Fournisseur d'accès", "Internet provider"), tr("introuvable (service indisponible)", "not found (service unavailable)").into())],
    }
}

/// Lit la réponse JSON d'ipwho.is.
pub fn parse_provider(text: &str) -> Option<Vec<(&'static str, String)>> {
    let v: serde_json::Value = serde_json::from_str(text).ok()?;
    if v.get("success").and_then(|s| s.as_bool()) == Some(false) {
        return None;
    }
    let conn = v.get("connection")?;
    let get = |value: &serde_json::Value, key: &str| {
        value.get(key).and_then(|x| x.as_str()).filter(|s| !s.is_empty()).map(str::to_string)
    };
    let mut rows = Vec::new();
    let org = get(conn, "isp").or_else(|| get(conn, "org"))?;
    rows.push((tr("Fournisseur d'accès", "Internet provider"), org));
    if let Some(asn) = conn.get("asn").and_then(|a| a.as_u64()) {
        rows.push((tr("Réseau (ASN)", "Network (ASN)"), format!("AS{asn}")));
    }
    let place: Vec<String> = ["city", "region", "country"].iter().filter_map(|k| get(&v, k)).collect();
    if !place.is_empty() {
        rows.push((tr("Localisation approximative", "Approximate location"), place.join(", ")));
    }
    Some(rows)
}

/// Nom de la machine d'après les variables d'environnement usuelles.
fn machine_name() -> String {
    ["COMPUTERNAME", "HOSTNAME", "HOST"]
        .iter()
        .find_map(|name| std::env::var(name).ok().filter(|v| !v.trim().is_empty()))
        .or_else(|| std::fs::read_to_string("/etc/hostname").ok().map(|t| t.trim().to_string()))
        .unwrap_or_else(|| tr("inconnu", "unknown").into())
}

/// Adresse IP publique, demandée à un service externe (délai de 6 s) ; un message explique l'échec.
fn public_ip() -> String {
    let config = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(6)))
        .build();
    let agent = ureq::Agent::new_with_config(config);
    match agent.get("https://api.ipify.org").call() {
        Ok(mut response) => response
            .body_mut()
            .read_to_string()
            .ok()
            .map(|text| text.trim().to_string())
            .filter(|text| text.parse::<IpAddr>().is_ok())
            .unwrap_or_else(|| tr("réponse inattendue du service", "unexpected reply from the service").into()),
        Err(_) => tr("introuvable (pas d'accès à internet ?)", "not found (no internet access?)").into(),
    }
}

/// Passerelle par défaut IPv4.
pub fn default_gateway() -> Option<Ipv4Addr> {
    if let Ok(text) = std::fs::read_to_string("/proc/net/route") {
        return parse_proc_route(&text);
    }
    if cfg!(windows) {
        return parse_windows_route(&command_text("route", &["print", "-4"])?);
    }
    parse_macos_route(&command_text("route", &["-n", "get", "default"])?)
}

/// Serveurs DNS configurés sur la machine.
pub fn dns_servers() -> Vec<Ipv4Addr> {
    if cfg!(windows) {
        let text = command_text(
            "powershell",
            &[
                "-NoProfile",
                "-Command",
                "Get-DnsClientServerAddress -AddressFamily IPv4 | ForEach-Object { $_.ServerAddresses }",
            ],
        )
        .unwrap_or_default();
        return parse_address_lines(&text);
    }
    std::fs::read_to_string("/etc/resolv.conf")
        .map(|text| parse_resolv_conf(&text))
        .unwrap_or_default()
}

/// `/proc/net/route` : la route par défaut a la destination `00000000` ; l'adresse est en hexadécimal
/// petit-boutiste (`010200C0` = 192.0.2.1).
pub fn parse_proc_route(text: &str) -> Option<Ipv4Addr> {
    text.lines().skip(1).find_map(|line| {
        let columns: Vec<&str> = line.split_whitespace().collect();
        if columns.len() < 3 || columns[1] != "00000000" {
            return None;
        }
        let value = u32::from_str_radix(columns[2], 16).ok()?;
        let ip = Ipv4Addr::from(value.to_le_bytes());
        (!ip.is_unspecified()).then_some(ip)
    })
}

/// `route print -4` (Windows) : ligne `0.0.0.0  0.0.0.0  192.168.1.1  192.168.1.42  25`
/// (chiffres seulement, donc indépendante de la langue). On garde la route de plus petite métrique.
pub fn parse_windows_route(text: &str) -> Option<Ipv4Addr> {
    text.lines()
        .filter_map(|line| {
            let c: Vec<&str> = line.split_whitespace().collect();
            if c.len() >= 5 && c[0] == "0.0.0.0" && c[1] == "0.0.0.0" {
                let gateway: Ipv4Addr = c[2].parse().ok()?;
                let metric: u32 = c[4].parse().ok()?;
                Some((metric, gateway))
            } else {
                None
            }
        })
        .min_by_key(|(metric, _)| *metric)
        .map(|(_, gateway)| gateway)
}

/// `route -n get default` (macOS) : ligne `    gateway: 192.168.1.1`.
pub fn parse_macos_route(text: &str) -> Option<Ipv4Addr> {
    text.lines()
        .find_map(|line| line.trim().strip_prefix("gateway:")?.trim().parse().ok())
}

/// Serveurs DNS IPv4 d'un fichier `resolv.conf` (lignes `nameserver`).
pub fn parse_resolv_conf(text: &str) -> Vec<Ipv4Addr> {
    text.lines()
        .filter_map(|line| line.trim().strip_prefix("nameserver")?.trim().parse().ok())
        .collect()
}

/// Une adresse IPv4 par ligne (sortie de PowerShell) ; le reste est ignoré.
pub fn parse_address_lines(text: &str) -> Vec<Ipv4Addr> {
    let mut found: Vec<Ipv4Addr> = Vec::new();
    for ip in text.lines().filter_map(|line| line.trim().parse::<Ipv4Addr>().ok()) {
        if !found.contains(&ip) {
            found.push(ip);
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gateway_from_each_system() {
        let linux = "Iface\tDestination\tGateway\tFlags\neth0\t00000000\t0102A8C0\t0003\neth0\t0002A8C0\t00000000\t0001\n";
        assert_eq!(parse_proc_route(linux), Some(Ipv4Addr::new(192, 168, 2, 1)));
        assert_eq!(parse_proc_route("Iface\tDestination\tGateway\n"), None);

        let windows = "IPv4 Table de routage\n  0.0.0.0   0.0.0.0   192.168.1.254   192.168.1.42   50\n  0.0.0.0   0.0.0.0   192.168.1.1   192.168.1.42   25\n  127.0.0.0 255.0.0.0 On-link 127.0.0.1 331\n";
        assert_eq!(parse_windows_route(windows), Some(Ipv4Addr::new(192, 168, 1, 1)));

        let mac = "   route to: default\ndestination: default\n       mask: default\n    gateway: 192.168.0.1\n  interface: en0\n";
        assert_eq!(parse_macos_route(mac), Some(Ipv4Addr::new(192, 168, 0, 1)));
        assert_eq!(parse_macos_route("rien"), None);
    }

    #[test]
    fn dns_servers_are_read() {
        let conf = "# commentaire\nnameserver 192.168.1.1\nnameserver 2001:4860:4860::8888\nsearch lan\nnameserver 1.1.1.1\n";
        assert_eq!(
            parse_resolv_conf(conf),
            [Ipv4Addr::new(192, 168, 1, 1), Ipv4Addr::new(1, 1, 1, 1)]
        );
        let ps = "192.168.1.1\r\n1.1.1.1\r\n192.168.1.1\r\n\r\nfe80::1\r\n";
        assert_eq!(
            parse_address_lines(ps),
            [Ipv4Addr::new(192, 168, 1, 1), Ipv4Addr::new(1, 1, 1, 1)]
        );
    }

    #[test]
    fn the_report_lists_interfaces_without_internet() {
        let output = ConnectionInfo.run(&Input::new().with("public_ip", false)).unwrap();
        let labels: Vec<&str> = output.table.iter().map(|e| e.label.as_str()).collect();
        assert_eq!(labels[..3], ["Nom de la machine", "Passerelle (box ou routeur)", "Serveurs DNS"]);
        assert!(labels.contains(&"IPv6"));
        assert!(!output.grid.unwrap().rows.is_empty());
    }

    #[test]
    fn natures_are_guessed_from_names() {
        assert_eq!(nature_of("lo"), "Boucle locale");
        assert_eq!(nature_of("wlp3s0"), "Wi-Fi");
        assert_eq!(nature_of("enp0s31f6"), "Filaire (Ethernet)");
        assert_eq!(nature_of("wg0"), "VPN / tunnel");
        assert_eq!(nature_of("docker0"), "Virtuelle");
        assert_eq!(nature_of("Wi-Fi"), "Wi-Fi");
        assert_eq!(nature_of("NordLynx"), "VPN / tunnel");
    }

    #[test]
    fn provider_answer_is_parsed() {
        let json = r#"{"ip":"1.2.3.4","success":true,"city":"Paris","region":"Île-de-France","country":"France","connection":{"asn":12322,"org":"Free SAS","isp":"Free SAS"}}"#;
        let rows = parse_provider(json).unwrap();
        assert_eq!(rows[0], ("Fournisseur d'accès", "Free SAS".to_string()));
        assert_eq!(rows[1].1, "AS12322");
        assert_eq!(rows[2].1, "Paris, Île-de-France, France");
        assert!(parse_provider(r#"{"success":false}"#).is_none());
        assert!(parse_provider("pas du json").is_none());
    }
}
