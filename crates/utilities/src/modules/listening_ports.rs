//! « Ports en écoute » : qui écoute sur cette machine, avec le programme et son numéro de processus (équivalent de
//! `netstat -ab` / `ss -ltnp`), et si le port est joignable depuis le réseau ou seulement depuis la machine.
//! Linux : `/proc` ; Windows : `netstat -ano` + `tasklist` ; macOS : `lsof`.

use std::collections::HashMap;
use std::net::IpAddr;

use multitool_core::i18n::tr;
use multitool_core::tf;
use multitool_core::{Field, Grid, Input, Output, Utility, UtilityError, UtilityInfo};
use serde_json::json;


pub fn register(registry: &mut multitool_core::Registry) {
    registry.register(Box::new(ListeningPorts));
}

pub struct ListeningPorts;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Socket {
    pub proto: &'static str,
    pub local: IpAddr,
    pub port: u16,
    pub remote: String,
    pub state: String,
    pub pid: Option<u32>,
    pub process: String,
}

impl Utility for ListeningPorts {
    fn info(&self) -> UtilityInfo {
        UtilityInfo::new(
            "listening_ports",
            tr("Ports en écoute", "Listening ports"),
            tr("Liste les ports ouverts sur cette machine avec le programme qui les utilise, et indique lesquels sont joignables depuis le réseau.", "Lists the open ports on this machine with the program that uses them, and shows which ones can be reached from the network."),
            "Réseau",
        ).watchable().order(110)
    }

    fn fields(&self) -> Vec<Field> {
        vec![
            Field::checkbox("established", tr("Afficher aussi les connexions en cours (établies)", "Also show current (established) connections")).default_value(json!(false)),
            Field::text("filter", tr("Filtrer (port, programme ou service)", "Filter (port, program or service)")).placeholder(tr("ex. 22, nginx, ssh", "e.g. 22, nginx, ssh")).optional(),
        ]
    }

    fn run(&self, input: &Input) -> Result<Output, UtilityError> {
        let sockets = read_sockets().map_err(UtilityError::Failed)?;
        Ok(report(sockets, input.bool("established"), input.string("filter").trim()))
    }
}

/// Mise en forme et tri, indépendants du système (testés sur des données écrites à la main).
pub fn report(mut sockets: Vec<Socket>, established: bool, filter: &str) -> Output {
    sockets.retain(|s| established || s.state == "En écoute" || s.proto == "UDP" && s.remote.is_empty());
    let filter = filter.to_lowercase();
    if !filter.is_empty() {
        sockets.retain(|s| {
            s.port.to_string() == filter
                || s.process.to_lowercase().contains(&filter)
                || super::network_tools::services::service_name(s.port).to_lowercase().contains(&filter)
        });
    }
    let exposed = |s: &Socket| s.local.is_unspecified() || (!s.local.is_loopback() && s.state == "En écoute");
    sockets.sort_by(|a, b| exposed(b).cmp(&exposed(a)).then(a.port.cmp(&b.port)).then(a.proto.cmp(b.proto)));
    sockets.dedup();
    let mut grid = Grid::new(&[tr("Protocole", "Protocol"), tr("Adresse locale", "Local address"), tr("Port", "Port"), tr("Service", "Service"), tr("État", "State"), tr("Joignable depuis", "Reachable from"), "PID", tr("Programme", "Program"), tr("Risque", "Risk"), tr("Chemin du programme", "Program path")]);
    let mut risky = 0;
    let (mut open_network, mut local_only, mut unknown_owner) = (0, 0, 0);
    for s in &sockets {
        let reach = if s.local.is_loopback() {
            local_only += 1;
            tr("Cette machine seulement", "This machine only")
        } else if s.local.is_unspecified() {
            open_network += 1;
            tr("Tout le réseau (toutes les interfaces)", "The whole network (all interfaces)")
        } else {
            open_network += 1;
            tr("Une seule interface", "A single interface")
        };
        if s.pid.is_none() {
            unknown_owner += 1;
        }
        let service = super::network_tools::services::service_name(s.port);
        grid.push(vec![
            s.proto.into(),
            s.local.to_string(),
            s.port.to_string(),
            if service.is_empty() { "—".into() } else { service.into() },
            if s.remote.is_empty() || s.state == "En écoute" { state_label(&s.state).to_string() } else { format!("{} ({})", state_label(&s.state), s.remote) },
            reach.into(),
            s.pid.map(|p| p.to_string()).unwrap_or_else(|| "—".into()),
            if s.process.is_empty() { tr("— (non lisible)", "— (unreadable)").into() } else { s.process.clone() },
            exposure_risk(s),
            s.pid.and_then(program_path).unwrap_or_else(|| "—".into()),
        ]);
        if exposure(s).is_some_and(|(level, _)| level == "Élevé") {
            risky += 1;
        }
    }
    let mut out = Output::table(vec![
        (tr("Ports affichés", "Ports shown"), sockets.len().to_string()),
        (tr("Joignables depuis le réseau", "Reachable from the network"), open_network.to_string()),
        (tr("Cette machine seulement", "This machine only"), local_only.to_string()),
    ])
    .with_grid(grid);
    let mut notes = Vec::new();
    if open_network > 0 {
        notes.push(tr("Les ports « joignables depuis le réseau » sont ceux à surveiller : fermez ce qui ne sert pas (service à arrêter ou règle de pare-feu).", "The ports “reachable from the network” are the ones to watch: close whatever is not needed (service to stop or firewall rule)."));
    }
    if risky > 0 {
        notes.push(tr("« Élevé » : un service sensible (Telnet, bureau à distance, VNC, base de données…) écoute sur le réseau : limitez-le à cette machine ou protégez-le par un pare-feu.", "“High”: a sensitive service (Telnet, remote desktop, VNC, database…) is listening on the network: restrict it to this machine or protect it with a firewall."));
    }
    if unknown_owner > 0 {
        notes.push(tr("Programme non lisible pour certains ports : relancez Multitool en administrateur (ou avec sudo) pour voir ceux des autres comptes.", "Program unreadable for some ports: run Multitool again as administrator (or with sudo) to see those of other accounts."));
    }
    if sockets.is_empty() {
        notes.push(tr("Aucun port ne correspond.", "No port matches."));
    }
    if !notes.is_empty() {
        out = out.with_text(notes.join("\n"));
    }
    out
}

/// État d'une connexion dans la langue courante (en interne, l'état reste sa clé française : « En écoute », « Établie »…).
fn state_label(state: &str) -> &'static str {
    match state {
        "En écoute" => tr("En écoute", "Listening"),
        "Établie" => tr("Établie", "Established"),
        "Fermeture (TIME_WAIT)" => tr("Fermeture (TIME_WAIT)", "Closing (TIME_WAIT)"),
        "Fermeture (CLOSE_WAIT)" => tr("Fermeture (CLOSE_WAIT)", "Closing (CLOSE_WAIT)"),
        "Connexion (SYN envoyé)" => tr("Connexion (SYN envoyé)", "Connecting (SYN sent)"),
        "Fermeture" => tr("Fermeture", "Closing"),
        _ => tr("Autre", "Other"),
    }
}

/// Niveau de risque et conseil d'un port en écoute : seuls les ports joignables depuis le réseau comptent.
fn exposure(s: &Socket) -> Option<(&'static str, &'static str)> {
    if s.local.is_loopback() || s.state != "En écoute" && !(s.proto == "UDP" && s.remote.is_empty()) {
        return None;
    }
    super::network_tools::services::risk(s.port)
}

/// Risque d'un port en écoute, en une phrase (« Élevé : Telnet n'est pas chiffré… »), ou « — ».
pub fn exposure_risk(s: &Socket) -> String {
    match exposure(s) {
        Some((level, advice)) => tf!("{} : {advice}", "{}: {advice}", super::network_tools::services::level_label(level)),
        None => "—".into(),
    }
}

/// Chemin complet de l'exécutable d'un processus (Linux : `/proc/<pid>/exe`), s'il est lisible.
fn program_path(pid: u32) -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        std::fs::read_link(format!("/proc/{pid}/exe")).ok().map(|p| p.display().to_string().trim_end_matches(" (deleted)").to_string())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = pid;
        None
    }
}

// ---------- Linux : /proc ----------

/// Adresse IPv4 ou IPv6 écrite en hexadécimal dans `/proc/net`.
fn parse_hex_ip(hex: &str) -> Option<IpAddr> {
    match hex.len() {
        8 => {
            let n = u32::from_str_radix(hex, 16).ok()?;
            Some(IpAddr::V4(std::net::Ipv4Addr::from(n.swap_bytes())))
        }
        32 => {
            let mut octets = [0u8; 16];
            for (i, chunk) in (0..32).step_by(8).enumerate() {
                let w = u32::from_str_radix(&hex[chunk..chunk + 8], 16).ok()?.swap_bytes();
                octets[i * 4..i * 4 + 4].copy_from_slice(&w.to_be_bytes());
            }
            let ip = std::net::Ipv6Addr::from(octets);
            Some(IpAddr::V6(ip))
        }
        _ => None,
    }
}

/// Lit un fichier `/proc/net/tcp*` ou `udp*` : renvoie les sockets et leur numéro d'inode.
pub fn parse_proc_net(text: &str, proto: &'static str) -> Vec<(Socket, u64)> {
    let mut out = Vec::new();
    for line in text.lines().skip(1) {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 10 {
            continue;
        }
        let (Some((lip, lport)), Some((rip, rport))) = (f[1].split_once(':'), f[2].split_once(':')) else { continue };
        let (Some(local), Ok(port)) = (parse_hex_ip(lip), u16::from_str_radix(lport, 16)) else { continue };
        let remote_port = u16::from_str_radix(rport, 16).unwrap_or(0);
        let remote = match parse_hex_ip(rip) {
            Some(ip) if remote_port != 0 => format!("{ip}:{remote_port}"),
            _ => String::new(),
        };
        let state = match (proto, f[3]) {
            ("TCP", "0A") => "En écoute",
            ("TCP", "01") => "Établie",
            ("TCP", "06") => "Fermeture (TIME_WAIT)",
            ("TCP", "08") => "Fermeture (CLOSE_WAIT)",
            ("TCP", "02") => "Connexion (SYN envoyé)",
            ("TCP", _) => "Autre",
            ("UDP", _) => "En écoute",
            _ => "Autre",
        };
        let Ok(inode) = f[9].parse::<u64>() else { continue };
        out.push((Socket { proto, local, port, remote, state: state.into(), pid: None, process: String::new() }, inode));
    }
    out
}

/// Associe chaque connexion de `/proc` (numéro d'inode) au processus qui la possède.
#[cfg(target_os = "linux")]
fn inode_owners() -> HashMap<u64, (u32, String)> {
    let mut map = HashMap::new();
    let Ok(dir) = std::fs::read_dir("/proc") else { return map };
    for entry in dir.flatten() {
        let Some(pid) = entry.file_name().to_str().and_then(|n| n.parse::<u32>().ok()) else { continue };
        let Ok(fds) = std::fs::read_dir(entry.path().join("fd")) else { continue };
        let name = std::fs::read_to_string(entry.path().join("comm")).map(|s| s.trim().to_string()).unwrap_or_default();
        for fd in fds.flatten() {
            if let Ok(target) = std::fs::read_link(fd.path()) {
                if let Some(inode) = target.to_str().and_then(|t| t.strip_prefix("socket:[")).and_then(|t| t.strip_suffix(']')).and_then(|t| t.parse().ok()) {
                    map.entry(inode).or_insert((pid, name.clone()));
                }
            }
        }
    }
    map
}

// ---------- Windows : netstat -ano ----------

/// Lit la sortie de `netstat -ano` (Windows) : protocole, adresses, état et identifiant du processus.
#[cfg_attr(target_os = "linux", allow(dead_code))]
pub fn parse_netstat(text: &str) -> Vec<Socket> {
    let mut out = Vec::new();
    for line in text.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        let proto: &'static str = match f.first().map(|p| p.to_uppercase()).as_deref() {
            Some("TCP") => "TCP",
            Some("UDP") => "UDP",
            _ => continue,
        };
        let split = |addr: &str| -> Option<(IpAddr, u16)> {
            let (ip, port) = addr.rsplit_once(':')?;
            let ip = ip.trim_matches(['[', ']']);
            let ip = ip.split('%').next().unwrap_or(ip);
            Some((ip.parse().ok()?, port.parse().ok()?))
        };
        let Some((local, port)) = f.get(1).and_then(|a| split(a)) else { continue };
        let (state, pid, remote) = if proto == "TCP" {
            if f.len() < 5 {
                continue;
            }
            let st = match f[3].to_uppercase().as_str() {
                "LISTENING" | "ÉCOUTE" | "ECOUTE" | "À L’ÉCOUTE" => "En écoute",
                "ESTABLISHED" | "ÉTABLIE" | "ETABLIE" => "Établie",
                s if s.contains("WAIT") => "Fermeture",
                _ => "Autre",
            };
            let remote = if st == "En écoute" { String::new() } else { f[2].to_string() };
            (st, f[4].parse().ok(), remote)
        } else {
            if f.len() < 4 {
                continue;
            }
            ("En écoute", f[3].parse().ok(), String::new())
        };
        // Les états traduits (netstat français) : si inconnu et remote nul, on le traite comme en écoute.
        let state = if proto == "TCP" && state == "Autre" && f[2].ends_with(":0") { "En écoute" } else { state };
        out.push(Socket { proto, local, port, remote, state: state.into(), pid, process: String::new() });
    }
    out
}

/// Lit la sortie de `tasklist` (Windows) : nom du programme de chaque identifiant de processus.
#[cfg_attr(target_os = "linux", allow(dead_code))]
pub fn parse_tasklist(text: &str) -> HashMap<u32, String> {
    text.lines()
        .filter_map(|l| {
            let cells: Vec<&str> = l.trim().trim_matches('"').split("\",\"").collect();
            Some((cells.get(1)?.parse().ok()?, cells.first()?.to_string()))
        })
        .collect()
}

// ---------- macOS : lsof ----------

/// Lit la sortie de `lsof -i` (macOS) : programme, processus, protocole et adresses.
#[cfg_attr(target_os = "linux", allow(dead_code))]
pub fn parse_lsof(text: &str) -> Vec<Socket> {
    let mut out = Vec::new();
    for line in text.lines().skip(1) {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 9 {
            continue;
        }
        let proto: &'static str = if f.contains(&"TCP") { "TCP" } else if f.contains(&"UDP") { "UDP" } else { continue };
        let name_at = f.iter().position(|x| *x == proto).map(|i| i + 1).unwrap_or(8);
        let name = f[name_at];
        let (local_part, remote) = match name.split_once("->") {
            Some((l, r)) => (l, r.to_string()),
            None => (name, String::new()),
        };
        let Some((ip, port)) = local_part.rsplit_once(':') else { continue };
        let ip = ip.trim_matches(['[', ']']);
        let local: IpAddr = if ip == "*" { "0.0.0.0".parse().unwrap() } else { match ip.parse() { Ok(i) => i, Err(_) => continue } };
        let Ok(port) = port.parse() else { continue };
        let state = if line.contains("(LISTEN)") || (proto == "UDP" && remote.is_empty()) { "En écoute" } else if line.contains("(ESTABLISHED)") { "Établie" } else { "Autre" };
        out.push(Socket { proto, local, port, remote, state: state.into(), pid: f[1].parse().ok(), process: f[0].replace("\\x20", " ") });
    }
    out
}

/// Relève les ports ouverts avec leur processus, selon le système (`/proc`, `netstat` ou `lsof`).
pub(crate) fn read_sockets() -> Result<Vec<Socket>, String> {
    #[cfg(target_os = "linux")]
    {
        let owners = inode_owners();
        let mut all = Vec::new();
        for (file, proto) in [("tcp", "TCP"), ("tcp6", "TCP"), ("udp", "UDP"), ("udp6", "UDP")] {
            if let Ok(text) = std::fs::read_to_string(format!("/proc/net/{file}")) {
                for (mut s, inode) in parse_proc_net(&text, proto) {
                    if let Some((pid, name)) = owners.get(&inode) {
                        s.pid = Some(*pid);
                        s.process = name.clone();
                    }
                    all.push(s);
                }
            }
        }
        if all.is_empty() {
            return Err(tr("Impossible de lire /proc/net : les ports ne peuvent pas être listés ici.", "Cannot read /proc/net: the ports cannot be listed here.").into());
        }
        Ok(all)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let run = |program: &str, args: &[&str]| -> Option<String> {
            multitool_core::hidden_command(program).args(args).output().ok().map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        };
        if cfg!(windows) {
            let text = run("netstat", &["-ano"]).ok_or(tr("La commande netstat est introuvable.", "The netstat command was not found."))?;
            let names = run("tasklist", &["/fo", "csv", "/nh"]).map(|t| parse_tasklist(&t)).unwrap_or_default();
            let mut sockets = parse_netstat(&text);
            for s in &mut sockets {
                if let Some(n) = s.pid.and_then(|p| names.get(&p)) {
                    s.process = n.clone();
                }
            }
            Ok(sockets)
        } else {
            let text = run("lsof", &["-nP", "-iTCP", "-iUDP"]).ok_or(tr("La commande lsof est introuvable.", "The lsof command was not found."))?;
            Ok(parse_lsof(&text))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TCP: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 11111 1 0 100 0 0 10 0\n   1: 0100007F:0277 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 22222 1 0 100 0 0 10 0\n   2: 0A00000A:D2F0 5DB8D822:01BB 01 00000000:00000000 00:00000000 00000000  1000        0 33333 1 0 100 0 0 10 0\n";
    const TCP6: &str = "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   0: 00000000000000000000000000000000:01BB 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 44444 1 0 100 0 0 10 0\n   1: 00000000000000000000000001000000:0277 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 55555 1 0 100 0 0 10 0\n";

    #[test]
    fn proc_net_is_decoded() {
        let v4 = parse_proc_net(TCP, "TCP");
        assert_eq!(v4.len(), 3);
        assert_eq!(v4[0].0.local.to_string(), "0.0.0.0");
        assert_eq!(v4[0].0.port, 22);
        assert_eq!(v4[0].1, 11111);
        assert_eq!(v4[1].0.local.to_string(), "127.0.0.1");
        assert_eq!(v4[1].0.port, 631);
        assert_eq!(v4[2].0.state, "Établie");
        assert_eq!(v4[2].0.remote, "34.216.184.93:443");
        let v6 = parse_proc_net(TCP6, "TCP");
        assert_eq!(v6[0].0.local.to_string(), "::");
        assert_eq!(v6[1].0.local.to_string(), "::1");
        assert_eq!(v6[1].0.port, 631);
    }

    fn sample() -> Vec<Socket> {
        let mut all: Vec<Socket> = parse_proc_net(TCP, "TCP").into_iter().chain(parse_proc_net(TCP6, "TCP")).map(|(s, _)| s).collect();
        all[0].pid = Some(812);
        all[0].process = "sshd".into();
        all
    }

    #[test]
    fn report_sorts_exposed_first_and_hides_established_by_default() {
        let out = report(sample(), false, "");
        let g = out.grid.unwrap();
        assert_eq!(g.rows.len(), 4);
        assert_eq!(g.rows[0][2], "22");
        assert_eq!(g.rows[0][7], "sshd");
        assert!(g.rows[0][5].starts_with("Tout le réseau"));
        assert!(g.rows.last().unwrap()[5].starts_with("Cette machine"));
        assert_eq!(out.table[1].value, "2");
        assert_eq!(out.table[2].value, "2");
        assert!(out.text.contains("administrateur"));
        assert_eq!(report(sample(), true, "").grid.unwrap().rows.len(), 5);
    }

    #[test]
    fn filter_matches_port_program_and_service() {
        assert_eq!(report(sample(), false, "sshd").grid.unwrap().rows.len(), 1);
        assert_eq!(report(sample(), false, "443").grid.unwrap().rows.len(), 1);
        assert_eq!(report(sample(), false, "ssh").grid.unwrap().rows.len(), 1);
        assert!(report(sample(), false, "zzz").text.contains("Aucun port"));
    }

    #[test]
    fn netstat_windows_english_and_french() {
        let text = "Connexions actives\n\n  Proto  Adresse locale         Adresse distante       État           PID\n  TCP    0.0.0.0:135            0.0.0.0:0              LISTENING       1032\n  TCP    192.168.1.5:50123      52.1.2.3:443           ESTABLISHED     4420\n  TCP    [::]:445               [::]:0                 LISTENING       4\n  UDP    0.0.0.0:5353           *:*                                    2210\n  UDP    [fe80::1%12]:1900      *:*                                    3300\n";
        let s = parse_netstat(text);
        assert_eq!(s.len(), 5);
        assert_eq!((s[0].port, s[0].state.as_str(), s[0].pid), (135, "En écoute", Some(1032)));
        assert_eq!(s[1].state, "Établie");
        assert_eq!(s[2].local.to_string(), "::");
        assert_eq!((s[3].proto, s[3].pid), ("UDP", Some(2210)));
        assert_eq!(s[4].local.to_string(), "fe80::1");
        let fr = "  TCP    0.0.0.0:80      0.0.0.0:0      ÉCOUTE       4\n";
        assert_eq!(parse_netstat(fr)[0].state, "En écoute");
        let names = parse_tasklist("\"svchost.exe\",\"1032\",\"Services\",\"0\",\"9 000 Ko\"\n\"System\",\"4\",\"Services\",\"0\",\"20 Ko\"\n");
        assert_eq!(names[&1032], "svchost.exe");
        assert_eq!(names[&4], "System");
    }

    #[test]
    fn lsof_macos_and_linux_format() {
        let text = "COMMAND   PID USER   FD   TYPE DEVICE SIZE/OFF NODE NAME\nControlCe 612 eliot    8u  IPv4 0x1      0t0  TCP *:7000 (LISTEN)\nControlCe 612 eliot    9u  IPv6 0x2      0t0  TCP [::1]:5000 (LISTEN)\nchrome   9001 eliot   30u  IPv4 0x3      0t0  TCP 10.0.0.5:51000->142.250.1.1:443 (ESTABLISHED)\nmDNSRespo 300 root     7u  IPv4 0x4      0t0  UDP *:5353\n";
        let s = parse_lsof(text);
        assert_eq!(s.len(), 4);
        assert_eq!((s[0].port, s[0].local.to_string(), s[0].process.as_str()), (7000, "0.0.0.0".into(), "ControlCe"));
        assert_eq!(s[1].local.to_string(), "::1");
        assert_eq!((s[2].state.as_str(), s[2].remote.as_str()), ("Établie", "142.250.1.1:443"));
        assert_eq!((s[3].proto, s[3].state.as_str()), ("UDP", "En écoute"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn real_listener_is_found_with_its_program() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let out = report(read_sockets().unwrap(), false, &port.to_string());
        let g = out.grid.unwrap();
        assert_eq!(g.rows.len(), 1, "{g:?}");
        assert_eq!(g.rows[0][1], "127.0.0.1");
        assert_eq!(g.rows[0][6], std::process::id().to_string());
        drop(listener);
    }

    #[test]
    fn only_exposed_sensitive_ports_are_flagged() {
        let sock = |local: &str, port: u16| Socket { proto: "TCP", local: local.parse().unwrap(), port, remote: String::new(), state: "En écoute".into(), pid: None, process: String::new() };
        assert!(exposure_risk(&sock("0.0.0.0", 3389)).starts_with("Élevé"));
        assert!(exposure_risk(&sock("127.0.0.1", 3389)).starts_with('—'));
        assert_eq!(exposure_risk(&sock("0.0.0.0", 54321)), "—");
        let out = report(vec![sock("0.0.0.0", 23)], false, "");
        assert!(out.text.contains("service sensible"));
        assert_eq!(out.grid.unwrap().columns.len(), 10);
    }

    #[test]
    fn states_and_risks_follow_the_language() {
        let sock = |local: &str, port: u16| Socket { proto: "TCP", local: local.parse().unwrap(), port, remote: String::new(), state: "En écoute".into(), pid: None, process: String::new() };
        multitool_core::with_lang(multitool_core::Lang::En, || {
            assert_eq!(state_label("En écoute"), "Listening");
            assert_eq!(state_label("Établie"), "Established");
            assert!(exposure_risk(&sock("0.0.0.0", 3389)).starts_with("High: Remote desktop"));
            // Le niveau reste reconnu en interne, quelle que soit la langue (comptage des ports à risque élevé).
            assert!(exposure(&sock("0.0.0.0", 3389)).is_some_and(|(level, _)| level == "Élevé"));
        });
        assert!(exposure_risk(&sock("0.0.0.0", 3389)).starts_with("Élevé"));
    }

}
