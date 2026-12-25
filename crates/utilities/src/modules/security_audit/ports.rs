//! Ports TCP en écoute sur **toutes** les interfaces (donc joignables depuis le réseau, pas
//! seulement depuis cette machine), et signalement de ceux dont l'exposition est risquée.

use std::collections::BTreeSet;

use super::host::{Host, Os};
use super::{Finding, Level};

use multitool_core::i18n::tr;
use multitool_core::tf;

/// (port, service, gravité, conseil)
fn risky() -> [(u16, &'static str, Level, &'static str); 14] {
    [
    (23, "Telnet", Level::Critical, tr("Telnet circule en clair : désactivez-le et utilisez SSH.", "Telnet is sent in clear text: disable it and use SSH.")),
    (21, "FTP", Level::High, tr("FTP circule en clair : préférez SFTP, ou désactivez le service.", "FTP is sent in clear text: prefer SFTP, or disable the service.")),
    (445, tr("Partage de fichiers Windows (SMB)", "Windows file sharing (SMB)"), Level::High, tr("Bloquez le port 445 au pare-feu pour les réseaux publics et désactivez le partage inutile.", "Block port 445 on the firewall for public networks and disable unneeded sharing.")),
    (135, tr("Appel de procédure distante Windows (RPC)", "Windows remote procedure call (RPC)"), Level::Medium, tr("Gardez le pare-feu actif ; le port ne doit pas être joignable depuis internet.", "Keep the firewall on; the port must not be reachable from the internet.")),
    (3389, tr("Bureau à distance (RDP)", "Remote Desktop (RDP)"), Level::High, tr("Désactivez le Bureau à distance, ou limitez-le au réseau local / à un VPN avec authentification NLA.", "Disable Remote Desktop, or limit it to the local network / a VPN with NLA authentication.")),
    (5900, "VNC", Level::High, tr("VNC est peu protégé : passez par un tunnel SSH ou un VPN, ou arrêtez-le.", "VNC is poorly protected: go through an SSH tunnel or a VPN, or stop it.")),
    (3306, "MySQL / MariaDB", Level::High, tr("Faites écouter la base sur 127.0.0.1 uniquement (bind-address).", "Make the database listen on 127.0.0.1 only (bind-address).")),
    (5432, "PostgreSQL", Level::High, tr("Faites écouter la base sur localhost uniquement (listen_addresses).", "Make the database listen on localhost only (listen_addresses).")),
    (6379, "Redis", Level::Critical, tr("Redis sans mot de passe est souvent pris en quelques minutes : bind 127.0.0.1 et requirepass.", "Redis without a password is often taken over within minutes: bind 127.0.0.1 and requirepass.")),
    (27017, "MongoDB", Level::High, tr("Faites écouter MongoDB sur 127.0.0.1 et activez l'authentification.", "Make MongoDB listen on 127.0.0.1 and enable authentication.")),
    (11211, "Memcached", Level::High, tr("Faites écouter memcached sur 127.0.0.1 uniquement.", "Make memcached listen on 127.0.0.1 only.")),
    (9200, "Elasticsearch", Level::High, tr("Limitez network.host à localhost et activez l'authentification.", "Limit network.host to localhost and enable authentication.")),
    (2375, tr("API Docker non chiffrée", "Unencrypted Docker API"), Level::Critical, tr("Quiconque l'atteint prend le contrôle de la machine : désactivez-la ou utilisez TLS (port 2376).", "Anyone who reaches it takes control of the machine: disable it or use TLS (port 2376).")),
    (22, "SSH", Level::Low, tr("Normal si voulu ; sinon arrêtez le service. Sinon, interdisez le mot de passe (clés seulement).", "Normal if intended; otherwise stop the service. If it stays on, forbid passwords (keys only).")),
    ]
}

/// Ports TCP en écoute sur toutes les interfaces, ou `None` si la liste est illisible (fichiers `/proc` ou commande `netstat`
/// indisponibles). Tout système qui n'est ni Linux ni Windows est traité comme macOS.
pub fn exposed(host: &dyn Host) -> Option<BTreeSet<u16>> {
    match host.os() {
        Os::Linux => {
            let mut found = BTreeSet::new();
            let mut any = false;
            for file in ["/proc/net/tcp", "/proc/net/tcp6"] {
                if let Some(text) = host.read(file) {
                    any = true;
                    found.extend(parse_proc(&text));
                }
            }
            any.then_some(found)
        }
        Os::Windows => host.run("netstat", &["-ano", "-p", "TCP"]).map(|t| parse_windows(&t)),
        Os::Other => host.run("netstat", &["-an", "-p", "tcp"]).map(|t| parse_mac(&t)),
    }
}

/// `/proc/net/tcp` : état `0A` = en écoute ; adresse nulle = toutes les interfaces.
fn parse_proc(text: &str) -> BTreeSet<u16> {
    text.lines()
        .skip(1)
        .filter_map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            let (address, port) = f.get(1)?.split_once(':')?;
            // Adresse locale entièrement nulle (IPv4 ou IPv6) = toutes les interfaces ; le port est en hexadécimal.
            (f.get(3) == Some(&"0A") && address.chars().all(|c| c == '0'))
                .then(|| u16::from_str_radix(port, 16).ok())?
        })
        .collect()
}

/// `netstat -ano` : en écoute = adresse distante `0.0.0.0:0` ou `[::]:0` (indépendant de la langue).
fn parse_windows(text: &str) -> BTreeSet<u16> {
    text.lines()
        .filter_map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.len() < 4 || !f[0].eq_ignore_ascii_case("TCP") || !matches!(f[2], "0.0.0.0:0" | "[::]:0") {
                return None;
            }
            let local = f[1];
            let all = local.starts_with("0.0.0.0:") || local.starts_with("[::]:");
            all.then(|| local.rsplit_once(':')?.1.parse().ok())?
        })
        .collect()
}

/// `netstat -an -p tcp` (macOS) : `tcp4 0 0 *.22 *.* LISTEN`.
fn parse_mac(text: &str) -> BTreeSet<u16> {
    text.lines()
        .filter_map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.last() != Some(&"LISTEN") {
                return None;
            }
            f.get(3)?.strip_prefix("*.")?.parse().ok()
        })
        .collect()
}

/// Un constat par port risqué exposé, puis un constat de synthèse sur les autres ports ; « Non vérifié » si la liste est illisible.
pub fn checks(host: &dyn Host) -> Vec<Finding> {
    let title = tr("Ports ouverts au réseau", "Ports open to the network");
    let Some(open) = exposed(host) else {
        return vec![Finding::unknown(title, tr("La liste des ports en écoute n'a pas pu être lue.", "The list of listening ports could not be read."))];
    };
    let mut findings = Vec::new();
    for (port, service, level, advice) in risky() {
        if open.contains(&port) {
            findings.push(Finding::new(
                level,
                &tf!("Port {port} ouvert : {service}", "Port {port} open: {service}"),
                &tf!("Le port {port} accepte les connexions venant du réseau.", "Port {port} accepts connections coming from the network."),
                advice,
            ));
        }
    }
    let others = open.iter().filter(|p| !risky().iter().any(|r| r.0 == **p)).count();
    findings.push(if findings.is_empty() {
        Finding::ok(title, &tf!("Aucun service sensible n'est exposé ({} autre(s) port(s) en écoute).", "No sensitive service is exposed ({} other port(s) listening).", others))
    } else {
        Finding::ok(tr("Autres ports en écoute", "Other listening ports"), &tf!("{others} autre(s) port(s) ouverts au réseau ; vérifiez qu'ils sont voulus.", "{others} other port(s) open to the network; check that they are intended."))
    });
    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn linux_listing_keeps_only_listening_sockets_on_all_interfaces() {
        let text = "  sl  local rem st\n 0: 00000000:0017 00000000:0000 0A x\n 1: 0100007F:0CEA 00000000:0000 0A x\n 2: 00000000:01BB 0A0A0A0A:9999 01 x\n 3: 00000000000000000000000000000000:1F90 00000000000000000000000000000000:0000 0A x\n";
        assert_eq!(parse_proc(text), BTreeSet::from([23, 8080]));
    }

    #[test]
    fn windows_listing_ignores_the_language_of_the_state_column() {
        let text = "  Proto  Adresse locale  Adresse distante  État  PID\n  TCP    0.0.0.0:135   0.0.0.0:0   À L’ÉCOUTE   1000\n  TCP    127.0.0.1:5000   0.0.0.0:0   À L’ÉCOUTE   1\n  TCP    [::]:445   [::]:0   LISTENING   4\n  TCP    192.168.1.5:50000   1.2.3.4:443   ESTABLISHED   9\n";
        assert_eq!(parse_windows(text), BTreeSet::from([135, 445]));
    }

    #[test]
    fn mac_listing_reads_wildcard_listeners() {
        let text = "tcp4  0  0  *.22  *.*  LISTEN\ntcp4  0  0  127.0.0.1.631  *.*  LISTEN\ntcp4  0  0  10.0.0.2.5000  1.2.3.4.443  ESTABLISHED\n";
        assert_eq!(parse_mac(text), BTreeSet::from([22]));
    }

    #[test]
    fn risky_services_are_reported_with_advice() {
        let host = super::super::host::FakeHost::linux_bad();
        let found = checks(&host);
        assert_eq!(found[0].level, Level::Critical);
        assert!(found[0].title.contains("Telnet") && !found[0].fix.is_empty());
    }
}
