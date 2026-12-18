//! « Informations sur ma connexion » : cartes réseau, passerelle, serveurs DNS, adresse publique.

use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use multitool_core::{Field, Grid, Input, Output, Utility, UtilityError, UtilityInfo};
use serde_json::json;

use super::command_text;

pub struct ConnectionInfo;

impl Utility for ConnectionInfo {
    fn info(&self) -> UtilityInfo {
        UtilityInfo::new(
            "connection_info",
            "Informations sur ma connexion",
            "Affiche vos cartes réseau, votre passerelle, vos serveurs DNS et votre adresse IP publique.",
            "Réseau",
        ).order(10)
    }

    fn fields(&self) -> Vec<Field> {
        vec![Field::checkbox(
            "public_ip",
            "Chercher mon adresse publique (contacte le service api.ipify.org)",
        )
        .default_value(json!(true))]
    }

    fn run(&self, input: &Input) -> Result<Output, UtilityError> {
        let mut grid = Grid::new(&["Carte", "Adresse IP", "Masque", "Type"]);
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
            ]);
        }

        let gateway = default_gateway().map_or("introuvable".to_string(), |ip| ip.to_string());
        let dns = dns_servers();
        let dns_text = if dns.is_empty() {
            "introuvables".to_string()
        } else {
            dns.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ")
        };
        let mut rows = vec![
            ("Nom de la machine", machine_name()),
            ("Passerelle (box ou routeur)", gateway),
            ("Serveurs DNS", dns_text),
        ];
        if input.bool("public_ip") {
            rows.push(("Adresse publique", public_ip()));
        }
        Ok(Output::table(rows).with_grid(grid))
    }
}

fn kind_of(addr: &if_addrs::IfAddr) -> &'static str {
    match addr.ip() {
        IpAddr::V4(ip) if ip.is_loopback() => "Boucle locale",
        IpAddr::V4(ip) if ip.is_link_local() => "Adresse automatique (APIPA)",
        IpAddr::V4(ip) if ip.is_private() => "IPv4 privée",
        IpAddr::V4(_) => "IPv4 publique",
        IpAddr::V6(ip) if ip.is_loopback() => "Boucle locale",
        IpAddr::V6(ip) if (ip.segments()[0] & 0xffc0) == 0xfe80 => "IPv6 locale au lien",
        IpAddr::V6(_) => "IPv6",
    }
}

fn machine_name() -> String {
    ["COMPUTERNAME", "HOSTNAME", "HOST"]
        .iter()
        .find_map(|name| std::env::var(name).ok().filter(|v| !v.trim().is_empty()))
        .or_else(|| std::fs::read_to_string("/etc/hostname").ok().map(|t| t.trim().to_string()))
        .unwrap_or_else(|| "inconnu".into())
}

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
            .unwrap_or_else(|| "réponse inattendue du service".into()),
        Err(_) => "introuvable (pas d'accès à internet ?)".into(),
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
        assert_eq!(labels, ["Nom de la machine", "Passerelle (box ou routeur)", "Serveurs DNS"]);
        assert!(!output.grid.unwrap().rows.is_empty());
    }
}
