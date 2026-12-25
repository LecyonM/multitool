//! Rattachement des paquets aux programmes et comptage des octets, sans réseau ni capture (donc testable).
//!
//! Un paquet capturé ne dit pas quel programme l'a émis : on le retrouve par la **table des connexions** du système
//! (la même que celle de « Ports en écoute ») : une connexion établie se reconnaît à ses deux extrémités, un port en
//! écoute ou un socket UDP à son seul port local.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::IpAddr;

use super::super::listening_ports::Socket;
use super::super::packet_capture::flow::Datagram;

use multitool_core::i18n::tr;

/// Nom affiché quand le système ne dit pas à quel programme appartient la connexion (droits insuffisants).
pub const UNREADABLE: &str = "(programme non lisible : droits administrateur nécessaires)";
/// Nom de la ligne des octets qu'aucune connexion connue n'explique.
pub const UNKNOWN: &str = "Non attribué (connexion trop brève ou inconnue)";

/// Nom d'un programme tel qu'on l'affiche : les deux noms spéciaux ci-dessus (clés françaises) sont traduits,
/// les autres noms viennent du système.
pub fn display_name(name: &str) -> String {
    if name == UNREADABLE {
        tr(UNREADABLE, "(program unreadable: administrator rights needed)").to_string()
    } else if name == UNKNOWN {
        tr(UNKNOWN, "Unassigned (connection too short-lived or unknown)").to_string()
    } else {
        name.to_string()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Proto {
    Tcp,
    Udp,
    Other,
}

impl Proto {
    pub fn from_ip(number: u8) -> Self {
        match number {
            6 => Proto::Tcp,
            17 => Proto::Udp,
            _ => Proto::Other,
        }
    }

    fn from_name(name: &str) -> Option<Self> {
        match name {
            "TCP" => Some(Proto::Tcp),
            "UDP" => Some(Proto::Udp),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Owner {
    pub pid: Option<u32>,
    pub name: String,
}

/// Connexions connues de la machine. Les relevés successifs **s'additionnent** : une connexion fermée pendant la
/// mesure reste attribuable.
#[derive(Debug, Default)]
pub struct Sockets {
    /// (protocole, port local, adresse distante, port distant) → programme.
    exact: HashMap<(Proto, u16, IpAddr, u16), Owner>,
    /// (protocole, port local) → programme : port en écoute ou socket UDP sans correspondant.
    by_port: HashMap<(Proto, u16), Owner>,
    /// Adresses de cette machine (celles de ses connexions et de ses cartes réseau).
    local: HashSet<IpAddr>,
}

/// « 1.2.3.4:443 », « [::1]:443 » ou « ::1:443 » (forme de `/proc` écrite par « Ports en écoute ») → adresse et port.
fn parse_remote(text: &str) -> Option<(IpAddr, u16)> {
    let (ip, port) = text.rsplit_once(':')?;
    // Sous Windows une adresse IPv6 locale au lien porte l'interface : « [fe80::1%12]:443 ».
    let ip = ip.trim_start_matches('[').trim_end_matches(']').split('%').next()?.parse().ok()?;
    Some((ip, port.parse().ok().filter(|p| *p != 0)?))
}

impl Sockets {
    /// Ajoute un relevé de la table des connexions.
    pub fn merge(&mut self, sockets: &[Socket]) {
        for s in sockets {
            let Some(proto) = Proto::from_name(s.proto) else { continue };
            let owner = Owner {
                pid: s.pid,
                name: if s.process.is_empty() { UNREADABLE.to_string() } else { s.process.clone() },
            };
            if !s.local.is_unspecified() {
                self.local.insert(s.local);
            }
            if let Some((remote_ip, remote_port)) = parse_remote(&s.remote) {
                self.exact.insert((proto, s.port, remote_ip, remote_port), owner.clone());
            }
            // Le port seul : on garde de préférence un propriétaire lisible.
            let known = self.by_port.get(&(proto, s.port)).is_some_and(|o| o.pid.is_some());
            if !known || owner.pid.is_some() {
                self.by_port.insert((proto, s.port), owner);
            }
        }
    }

    /// Ajoute des adresses connues de la machine (cartes réseau).
    pub fn add_local(&mut self, addresses: impl IntoIterator<Item = IpAddr>) {
        self.local.extend(addresses);
    }

    /// L'adresse est-elle celle de cette machine ? (boucle locale comprise)
    pub fn is_local(&self, ip: IpAddr) -> bool {
        ip.is_loopback() || self.local.contains(&ip)
    }

    fn owner(&self, proto: Proto, local_port: u16, remote: IpAddr, remote_port: u16) -> Option<&Owner> {
        if proto == Proto::Other {
            return None;
        }
        self.exact.get(&(proto, local_port, remote, remote_port)).or_else(|| self.by_port.get(&(proto, local_port)))
    }
}

/// Ce qu'un programme a envoyé et reçu pendant la mesure.
#[derive(Debug, Default)]
pub struct Usage {
    pub up: u64,
    pub down: u64,
    pub packets: u64,
    pub pids: BTreeSet<u32>,
    pub connections: HashSet<(Proto, u16, IpAddr, u16)>,
    /// Octets échangés avec chaque correspondant (adresse distante).
    pub peers: HashMap<IpAddr, u64>,
}

impl Usage {
    pub fn total(&self) -> u64 {
        self.up + self.down
    }

    /// Le correspondant avec lequel il y a eu le plus d'échanges.
    pub fn top_peer(&self) -> Option<IpAddr> {
        self.peers.iter().max_by(|a, b| a.1.cmp(b.1).then(b.0.cmp(a.0))).map(|(ip, _)| *ip)
    }
}

/// Clé d'une connexion : (protocole, port local, adresse distante, port distant).
pub type Conn = (Proto, u16, IpAddr, u16);

/// Octets d'une connexion que la table du système n'expliquait pas encore : un relevé ultérieur peut la rattacher.
#[derive(Debug, Default, Clone, Copy)]
struct Pending {
    up: u64,
    down: u64,
    packets: u64,
}

#[derive(Debug, Default)]
pub struct Tally {
    /// Compter aussi les échanges entre deux programmes de cette machine (boucle locale).
    pub include_internal: bool,
    pub apps: HashMap<String, Usage>,
    pub unattributed: Usage,
    /// Connexions sans propriétaire connu pour l'instant (leurs octets sont aussi dans `unattributed`).
    pending: HashMap<Conn, Pending>,
    /// Une connexion inconnue est apparue depuis le dernier relevé de la table : la relire la rattacherait peut-être.
    needs_reload: bool,
    /// Octets échangés à l'intérieur de la machine et laissés de côté.
    pub internal_bytes: u64,
    /// Paquets qui ne concernent pas cette machine (adresses toutes deux étrangères).
    pub foreign_packets: u64,
    pub total_up: u64,
    pub total_down: u64,
}

#[derive(Clone, Copy)]
enum Way {
    Up,
    Down,
}

impl Tally {
    pub fn new(include_internal: bool) -> Self {
        Tally { include_internal, ..Tally::default() }
    }

    /// Compte un paquet : envoyé si la source est cette machine, reçu si la destination l'est.
    pub fn add(&mut self, sockets: &Sockets, packet: &Datagram) {
        let (src_local, dst_local) = (sockets.is_local(packet.src), sockets.is_local(packet.dst));
        let len = packet.ip_len as u64;
        let proto = Proto::from_ip(packet.proto);
        if src_local && dst_local && !self.include_internal {
            self.internal_bytes += len;
            return;
        }
        if !src_local && !dst_local {
            self.foreign_packets += 1;
            return;
        }
        if src_local {
            self.credit(sockets, Way::Up, proto, (packet.sport, packet.dst, packet.dport), len);
        }
        if dst_local {
            self.credit(sockets, Way::Down, proto, (packet.dport, packet.src, packet.sport), len);
        }
    }

    /// `end` : (port local, adresse distante, port distant).
    fn credit(&mut self, sockets: &Sockets, way: Way, proto: Proto, end: (u16, IpAddr, u16), len: u64) {
        let (local_port, remote, remote_port) = end;
        let owner = sockets.owner(proto, local_port, remote, remote_port).cloned();
        let key = (proto, local_port, remote, remote_port);
        if owner.is_none() {
            let pending = self.pending.entry(key).or_default();
            self.needs_reload |= pending.packets == 0 && proto != Proto::Other;
            match way {
                Way::Up => pending.up += len,
                Way::Down => pending.down += len,
            }
            pending.packets += 1;
        }
        let usage = match &owner {
            Some(owner) => self.apps.entry(owner.name.clone()).or_default(),
            None => &mut self.unattributed,
        };
        match way {
            Way::Up => usage.up += len,
            Way::Down => usage.down += len,
        }
        usage.packets += 1;
        if let Some(pid) = owner.and_then(|o| o.pid) {
            usage.pids.insert(pid);
        }
        usage.connections.insert(key);
        *usage.peers.entry(remote).or_default() += len;
        match way {
            Way::Up => self.total_up += len,
            Way::Down => self.total_down += len,
        }
    }

    /// Une connexion que la table ne connaissait pas est apparue depuis le dernier relevé.
    pub fn needs_reload(&self) -> bool {
        self.needs_reload
    }

    /// Après un nouveau relevé de la table : rattache les connexions jusque-là inconnues qui y figurent maintenant
    /// (une connexion brève est vue avant que le relevé périodique ne la lise).
    pub fn resolve(&mut self, sockets: &Sockets) {
        self.needs_reload = false;
        let keys: Vec<Conn> = self.pending.keys().copied().collect();
        for key in keys {
            let (proto, local_port, remote, remote_port) = key;
            let Some(owner) = sockets.owner(proto, local_port, remote, remote_port).cloned() else { continue };
            let Some(moved) = self.pending.remove(&key) else { continue };
            let bytes = moved.up + moved.down;
            let from = &mut self.unattributed;
            from.up -= moved.up;
            from.down -= moved.down;
            from.packets -= moved.packets;
            from.connections.remove(&key);
            if let Some(left) = from.peers.get_mut(&remote) {
                *left = left.saturating_sub(bytes);
                if *left == 0 {
                    from.peers.remove(&remote);
                }
            }
            let to = self.apps.entry(owner.name.clone()).or_default();
            to.up += moved.up;
            to.down += moved.down;
            to.packets += moved.packets;
            if let Some(pid) = owner.pid {
                to.pids.insert(pid);
            }
            to.connections.insert(key);
            *to.peers.entry(remote).or_default() += bytes;
        }
    }

    /// Les programmes, du plus bavard au plus discret, puis la ligne « non attribué » si elle n'est pas vide.
    pub fn ranking(&self) -> Vec<(&str, &Usage)> {
        let mut apps: Vec<(&str, &Usage)> = self.apps.iter().map(|(name, usage)| (name.as_str(), usage)).collect();
        apps.sort_by(|a, b| b.1.total().cmp(&a.1.total()).then(a.0.cmp(b.0)));
        if self.unattributed.packets > 0 {
            apps.push((UNKNOWN, &self.unattributed));
        }
        apps
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    fn ip(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(a, b, c, d))
    }

    fn socket(proto: &'static str, local: IpAddr, port: u16, remote: &str, pid: Option<u32>, process: &str) -> Socket {
        Socket { proto, local, port, remote: remote.into(), state: String::new(), pid, process: process.into() }
    }

    const ME: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10));
    const SERVER: IpAddr = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));

    fn packet(src: IpAddr, sport: u16, dst: IpAddr, dport: u16, proto: u8, len: usize) -> Datagram {
        Datagram { src, dst, proto, sport, dport, ip_len: len }
    }

    fn table() -> Sockets {
        let mut sockets = Sockets::default();
        sockets.merge(&[
            socket("TCP", ME, 50000, "93.184.216.34:443", Some(100), "firefox"),
            socket("TCP", ME, 50001, "93.184.216.34:443", Some(200), "curl"),
            socket("TCP", IpAddr::V4(Ipv4Addr::UNSPECIFIED), 22, "", Some(300), "sshd"),
            socket("UDP", IpAddr::V4(Ipv4Addr::UNSPECIFIED), 5353, "", None, ""),
        ]);
        sockets
    }

    #[test]
    fn two_connections_to_the_same_server_are_told_apart() {
        let sockets = table();
        let mut tally = Tally::new(false);
        tally.add(&sockets, &packet(ME, 50000, SERVER, 443, 6, 1000));
        tally.add(&sockets, &packet(SERVER, 443, ME, 50000, 6, 4000));
        tally.add(&sockets, &packet(ME, 50001, SERVER, 443, 6, 200));
        let firefox = &tally.apps["firefox"];
        assert_eq!((firefox.up, firefox.down, firefox.packets), (1000, 4000, 2));
        assert_eq!(firefox.pids.iter().copied().collect::<Vec<_>>(), vec![100]);
        let curl = &tally.apps["curl"];
        assert_eq!((curl.up, curl.down), (200, 0));
        assert_eq!((tally.total_up, tally.total_down), (1200, 4000));
        assert_eq!(firefox.top_peer(), Some(SERVER));
    }

    #[test]
    fn a_listening_port_owns_the_connections_accepted_on_it() {
        let sockets = table();
        let mut tally = Tally::new(false);
        let client = ip(203, 0, 113, 7);
        tally.add(&sockets, &packet(client, 41000, ME, 22, 6, 300));
        tally.add(&sockets, &packet(ME, 22, client, 41000, 6, 900));
        assert_eq!((tally.apps["sshd"].up, tally.apps["sshd"].down), (900, 300));
        assert!(tally.unattributed.packets == 0);
    }

    #[test]
    fn an_unreadable_owner_is_named_as_such_and_an_unknown_connection_is_unattributed() {
        let sockets = table();
        let mut tally = Tally::new(false);
        tally.add(&sockets, &packet(ip(192, 168, 1, 20), 5353, ME, 5353, 17, 120));
        assert_eq!(tally.apps[UNREADABLE].down, 120);
        tally.add(&sockets, &packet(ME, 60000, SERVER, 80, 6, 500));
        assert_eq!(tally.unattributed.up, 500);
        let ranking = tally.ranking();
        assert_eq!(ranking.last().map(|r| r.0), Some(UNKNOWN));
        assert_eq!(ranking[0].0, UNREADABLE);
    }

    #[test]
    fn traffic_inside_the_machine_is_left_out_unless_asked() {
        let mut sockets = Sockets::default();
        let lo = ip(127, 0, 0, 1);
        sockets.merge(&[
            socket("TCP", lo, 8000, "127.0.0.1:50500", Some(1), "server"),
            socket("TCP", lo, 50500, "127.0.0.1:8000", Some(2), "client"),
        ]);
        let request = packet(lo, 50500, lo, 8000, 6, 700);
        let mut ignored = Tally::new(false);
        ignored.add(&sockets, &request);
        assert_eq!((ignored.internal_bytes, ignored.total_up, ignored.apps.len()), (700, 0, 0));
        let mut counted = Tally::new(true);
        counted.add(&sockets, &request);
        assert_eq!(counted.apps["client"].up, 700);
        assert_eq!(counted.apps["server"].down, 700);
    }

    #[test]
    fn packets_of_other_machines_are_not_counted() {
        let sockets = table();
        let mut tally = Tally::new(false);
        tally.add(&sockets, &packet(ip(10, 9, 9, 9), 1, ip(10, 8, 8, 8), 2, 6, 100));
        assert_eq!((tally.foreign_packets, tally.total_up, tally.total_down), (1, 0, 0));
    }

    #[test]
    fn a_connection_closed_during_the_measure_stays_attributable_and_a_readable_owner_wins() {
        let mut sockets = Sockets::default();
        sockets.merge(&[socket("TCP", ME, 50000, "93.184.216.34:443", Some(100), "firefox")]);
        sockets.merge(&[socket("TCP", ME, 50002, "93.184.216.34:443", Some(5), "chrome")]);
        let mut tally = Tally::new(false);
        tally.add(&sockets, &packet(ME, 50000, SERVER, 443, 6, 10));
        tally.add(&sockets, &packet(ME, 50002, SERVER, 443, 6, 10));
        assert!(tally.apps.contains_key("firefox") && tally.apps.contains_key("chrome"));
        // Un second relevé qui ne voit plus le propriétaire (droits) ne remplace pas un propriétaire lisible.
        sockets.merge(&[socket("UDP", ME, 9000, "", Some(7), "dns")]);
        sockets.merge(&[socket("UDP", ME, 9000, "", None, "")]);
        tally.add(&sockets, &packet(SERVER, 53, ME, 9000, 17, 40));
        assert_eq!(tally.apps["dns"].down, 40);
    }

    #[test]
    fn remote_addresses_are_read_in_every_written_form() {
        assert_eq!(parse_remote("1.2.3.4:443"), Some((ip(1, 2, 3, 4), 443)));
        assert_eq!(parse_remote("[2001:db8::1]:443"), Some(("2001:db8::1".parse().unwrap(), 443)));
        assert_eq!(parse_remote("2001:db8::1:443"), Some(("2001:db8::1".parse().unwrap(), 443)));
        assert_eq!(parse_remote("[fe80::1%12]:443"), Some(("fe80::1".parse().unwrap(), 443)));
        assert_eq!(parse_remote(""), None);
        assert_eq!(parse_remote("0.0.0.0:0"), None);
        assert_eq!(parse_remote("*:*"), None);
    }

    #[test]
    fn a_short_connection_is_attributed_once_the_table_knows_it() {
        let mut sockets = Sockets::default();
        sockets.add_local([ME]);
        let mut tally = Tally::new(false);
        tally.add(&sockets, &packet(ME, 50000, SERVER, 443, 6, 1000));
        tally.add(&sockets, &packet(SERVER, 443, ME, 50000, 6, 3000));
        assert!(tally.needs_reload(), "une connexion inconnue demande un nouveau relevé");
        assert_eq!((tally.unattributed.up, tally.unattributed.down, tally.unattributed.packets), (1000, 3000, 2));
        // Le relevé suivant ne la connaît pas encore : rien ne change.
        tally.resolve(&sockets);
        assert!(!tally.needs_reload());
        assert_eq!(tally.unattributed.total(), 4000);
        // Puis elle figure dans la table : ses octets passent au programme, sans rien perdre ni compter deux fois.
        sockets.merge(&[socket("TCP", ME, 50000, "93.184.216.34:443", Some(100), "curl")]);
        tally.resolve(&sockets);
        assert_eq!((tally.unattributed.total(), tally.unattributed.packets, tally.unattributed.connections.len()), (0, 0, 0));
        assert!(tally.unattributed.peers.is_empty());
        let curl = &tally.apps["curl"];
        assert_eq!((curl.up, curl.down, curl.packets), (1000, 3000, 2));
        assert_eq!(curl.pids.iter().copied().collect::<Vec<_>>(), vec![100]);
        assert_eq!(curl.top_peer(), Some(SERVER));
        assert_eq!((tally.total_up, tally.total_down), (1000, 3000));
        assert!(tally.ranking().iter().all(|(name, _)| *name != UNKNOWN), "plus de ligne « non attribué » vide");
    }

    #[test]
    fn other_protocols_are_counted_but_never_attributed() {
        let sockets = table();
        let mut tally = Tally::new(false);
        tally.add(&sockets, &packet(ME, 0, SERVER, 0, 1, 84));
        assert_eq!(tally.unattributed.up, 84);
    }
}
