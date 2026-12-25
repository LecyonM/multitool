//! Découverte mDNS / DNS-SD (Bonjour, Avahi) : liste les services annoncés sur le réseau local.
//!
//! On interroge le groupe multicast `224.0.0.251:5353` depuis un port quelconque : la norme impose alors aux appareils de
//! répondre **directement** à l'émetteur (« réponse unicast héritée », RFC 6762 §6.7). Déroulement : on demande la liste des
//! types de service (`_services._dns-sd._udp.local`), puis les instances de chaque type, puis, pour celles dont la réponse
//! n'a pas apporté le port, le texte ou l'adresse, ces compléments.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use super::dns::{self, Data, Message, Name, Record};
use super::net::{self, Endpoint, Pace};

/// Adresse du groupe mDNS (remplaçable pour les essais).
pub const GROUP: &str = "224.0.0.251:5353";
const MAX_TYPES: usize = 200;
const MAX_INSTANCES: usize = 1000;
const MAX_HOSTS: usize = 1000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Service {
    /// Nom donné à l'appareil (« Imprimante du bureau »).
    pub name: String,
    /// Type de service sans `.local` (`_ipp._tcp`).
    pub kind: String,
    /// Nom d'hôte (`imprimante.local`), s'il est connu.
    pub host: Option<String>,
    /// Adresses : IPv4 d'abord.
    pub addresses: Vec<IpAddr>,
    pub port: Option<u16>,
    pub txt: Vec<(String, String)>,
}

#[derive(Default)]
struct Instance {
    /// Nom complet (`Bureau._ipp._tcp.local`), pour redemander ses détails.
    full: Name,
    name: String,
    kind: String,
    host: Option<Name>,
    port: Option<u16>,
    txt: Option<Vec<(String, String)>>,
    sources: BTreeSet<IpAddr>,
}

#[derive(Default)]
struct Host {
    name: String,
    addresses: BTreeSet<IpAddr>,
}

/// Ce qu'on a appris au fil des réponses ; `learn` dit quoi demander ensuite.
#[derive(Default)]
pub struct Browser {
    types: BTreeMap<String, String>,
    instances: BTreeMap<String, Instance>,
    hosts: BTreeMap<String, Host>,
    asked: HashSet<String>,
}

fn local(name: &str) -> Name {
    Name::parse(&format!("{name}.local"))
}

impl Browser {
    /// Premier paquet : la liste des types de service.
    pub fn first_query() -> Vec<u8> {
        dns::build_query(&[(Name::parse("_services._dns-sd._udp.local"), dns::TYPE_PTR)], true)
    }

    pub fn type_count(&self) -> usize {
        self.types.len()
    }

    fn ask_once(&mut self, key: String) -> bool {
        self.asked.insert(key)
    }

    /// Intègre un paquet reçu de `from` ; renvoie les paquets de questions à envoyer ensuite.
    pub fn learn(&mut self, message: &Message, from: IpAddr) -> Vec<Vec<u8>> {
        if !message.is_response {
            return Vec::new();
        }
        let mut questions: Vec<(Name, u16)> = Vec::new();
        // Les types et instances d'abord : un enregistrement SRV ou TXT du même paquet peut venir avant son PTR.
        for record in &message.records {
            self.learn_pointer(record, from, &mut questions);
        }
        for record in &message.records {
            self.learn_details(record);
        }
        self.ask_for_missing(&mut questions);
        if questions.is_empty() {
            return Vec::new();
        }
        questions.chunks(12).map(|chunk| dns::build_query(chunk, true)).collect()
    }

    fn learn_pointer(&mut self, record: &Record, from: IpAddr, questions: &mut Vec<(Name, u16)>) {
        let Data::Ptr(target) = &record.data else { return };
        let owner = record.name.key();
        if owner == "_services._dns-sd._udp.local" {
            let Some(kind) = target.without_local().filter(Name::is_service_type) else { return };
            if self.types.len() < MAX_TYPES && self.types.insert(kind.key(), kind.dotted()).is_none() && self.ask_once(format!("ptr:{}", kind.key())) {
                questions.push((local(&kind.dotted()), dns::TYPE_PTR));
            }
            return;
        }
        let Some(kind) = record.name.without_local().filter(Name::is_service_type) else { return };
        let Some((label, target_kind)) = target.split_instance() else { return };
        if target_kind.key() != kind.key() {
            return;
        }
        // Un service vu directement (sans passer par la liste des types) compte aussi comme type connu.
        self.types.entry(kind.key()).or_insert_with(|| kind.dotted());
        let key = target.key();
        if !self.instances.contains_key(&key) && self.instances.len() >= MAX_INSTANCES {
            return;
        }
        let instance = self.instances.entry(key.clone()).or_default();
        if instance.name.is_empty() {
            instance.full = target.clone();
            instance.name = label;
            instance.kind = kind.dotted();
        }
        instance.sources.insert(from);
    }

    /// Ce qui manque encore après lecture du paquet (port, texte, adresse) : demandé une seule fois par élément.
    fn ask_for_missing(&mut self, questions: &mut Vec<(Name, u16)>) {
        let mut wanted: Vec<(String, Name, u16)> = Vec::new();
        for (key, instance) in &self.instances {
            let full = instance.full.clone();
            if instance.port.is_none() {
                wanted.push((format!("srv:{key}"), full.clone(), dns::TYPE_SRV));
            }
            if instance.txt.is_none() {
                wanted.push((format!("txt:{key}"), full, dns::TYPE_TXT));
            }
            if let Some(host) = &instance.host {
                if self.hosts.get(&host.key()).is_none_or(|h| h.addresses.is_empty()) {
                    wanted.push((format!("a:{}", host.key()), host.clone(), dns::TYPE_A));
                    wanted.push((format!("aaaa:{}", host.key()), host.clone(), dns::TYPE_AAAA));
                }
            }
        }
        for (key, name, kind) in wanted {
            if self.ask_once(key) {
                questions.push((name, kind));
            }
        }
    }

    fn learn_details(&mut self, record: &Record) {
        match &record.data {
            Data::Srv { port, target } => {
                let key = record.name.key();
                if let Some(instance) = self.instances.get_mut(&key) {
                    instance.port = Some(*port);
                    instance.host = Some(target.clone());
                    let host_key = target.key();
                    if !self.hosts.contains_key(&host_key) && self.hosts.len() >= MAX_HOSTS {
                        return;
                    }
                    let known = self.hosts.entry(host_key).or_default();
                    if known.name.is_empty() {
                        known.name = target.dotted();
                    }
                }
            }
            Data::Txt(items) => {
                if let Some(instance) = self.instances.get_mut(&record.name.key()) {
                    instance.txt = Some(items.clone());
                }
            }
            Data::A(ip) => self.add_address(&record.name, IpAddr::V4(*ip)),
            Data::Aaaa(ip) => self.add_address(&record.name, IpAddr::V6(*ip)),
            _ => {}
        }
    }

    fn add_address(&mut self, owner: &Name, ip: IpAddr) {
        let key = owner.key();
        if !self.hosts.contains_key(&key) && self.hosts.len() >= MAX_HOSTS {
            return;
        }
        let host = self.hosts.entry(key).or_default();
        if host.name.is_empty() {
            host.name = owner.dotted();
        }
        host.addresses.insert(ip);
    }

    /// Les services trouvés. Sans adresse annoncée, celle de la machine qui a répondu en tient lieu.
    pub fn services(&self) -> Vec<Service> {
        self.instances
            .values()
            .map(|instance| {
                let host = instance.host.as_ref().and_then(|name| self.hosts.get(&name.key()));
                let mut addresses: Vec<IpAddr> = host.map(|h| h.addresses.iter().copied().collect()).unwrap_or_default();
                if addresses.is_empty() {
                    addresses = instance.sources.iter().copied().collect();
                }
                addresses.sort_by_key(|ip| (ip.is_ipv6(), *ip));
                Service {
                    name: instance.name.clone(),
                    kind: instance.kind.clone(),
                    host: instance.host.as_ref().map(Name::dotted),
                    addresses,
                    port: instance.port,
                    txt: instance.txt.clone().unwrap_or_default(),
                }
            })
            .collect()
    }
}

/// Résultat d'une écoute.
pub struct Found {
    pub services: Vec<Service>,
    pub types: usize,
}

/// Interroge le réseau pendant `duration` (arrêt anticipé si plus rien n'arrive).
pub fn scan(endpoints: &[Endpoint], dest: SocketAddr, duration: Duration) -> Result<Found, String> {
    let mut browser = Browser::default();
    let first = Browser::first_query();
    // Deux envois à une seconde d'écart, comme le recommande la norme (un paquet peut se perdre en Wi-Fi).
    let schedule = [(Duration::ZERO, first.clone()), (Duration::from_millis(1000).min(duration / 2), first)];
    let pace = Pace { min_run: Duration::from_millis(2200).min(duration), idle: Duration::from_millis(1300) };
    net::exchange(endpoints, dest, &schedule, duration, Some(pace), |packet| match dns::parse(&packet.data) {
        Ok(message) => browser.learn(&message, packet.from.ip()),
        Err(()) => Vec::new(),
    })?;
    Ok(Found { types: browser.type_count(), services: browser.services() })
}

#[cfg(test)]
mod tests {
    use super::dns::testing::*;
    use super::*;
    use std::net::{Ipv4Addr, UdpSocket};

    const SRC: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 40));

    fn feed(browser: &mut Browser, packet: Vec<u8>, from: IpAddr) -> Vec<Vec<(String, u16)>> {
        let message = dns::parse(&packet).unwrap();
        browser.learn(&message, from).iter().map(|q| questions(q)).collect()
    }

    #[test]
    fn types_then_instances_then_details_are_asked_once_each() {
        let mut browser = Browser::default();
        let asked = feed(&mut browser, response(&[Rr::Ptr("_services._dns-sd._udp.local", "_ipp._tcp.local"), Rr::Ptr("_services._dns-sd._udp.local", "_http._tcp.local")], &[]), SRC);
        assert_eq!(asked.concat(), vec![("_ipp._tcp.local".to_string(), dns::TYPE_PTR), ("_http._tcp.local".to_string(), dns::TYPE_PTR)]);
        // Le même type annoncé une seconde fois ne redemande rien.
        assert!(feed(&mut browser, response(&[Rr::Ptr("_services._dns-sd._udp.local", "_ipp._tcp.local")], &[]), SRC).is_empty());
        // Une instance sans détails : on demande son SRV et son TXT.
        let asked = feed(&mut browser, response(&[Rr::Ptr("_ipp._tcp.local", "Bureau._ipp._tcp.local")], &[]), SRC);
        assert_eq!(asked.concat(), vec![("bureau._ipp._tcp.local".to_string(), dns::TYPE_SRV), ("bureau._ipp._tcp.local".to_string(), dns::TYPE_TXT)]);
        // Son SRV arrive sans adresse : on demande A et AAAA du serveur.
        let asked = feed(&mut browser, response(&[Rr::Srv("Bureau._ipp._tcp.local", 631, "imprimante.local")], &[]), SRC);
        assert_eq!(asked.concat(), vec![("imprimante.local".to_string(), dns::TYPE_A), ("imprimante.local".to_string(), dns::TYPE_AAAA)]);
        // L'adresse arrive : plus rien à demander, et le service est complet.
        assert!(feed(&mut browser, response(&[Rr::A("imprimante.local", [192, 168, 1, 55]), Rr::Txt("Bureau._ipp._tcp.local", &["ty=HP"])], &[]), SRC).is_empty());
        let services = browser.services();
        assert_eq!(services.len(), 1);
        assert_eq!(services[0].name, "Bureau");
        assert_eq!(services[0].kind, "_ipp._tcp");
        assert_eq!(services[0].port, Some(631));
        assert_eq!(services[0].addresses, vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 55))]);
        assert_eq!(services[0].txt, vec![("ty".to_string(), "HP".to_string())]);
        assert_eq!(browser.type_count(), 2);
    }

    #[test]
    fn a_complete_answer_needs_no_followup_and_ipv4_comes_first() {
        let mut browser = Browser::default();
        let asked = feed(
            &mut browser,
            response(
                &[Rr::Ptr("_ssh._tcp.local", "Serveur._ssh._tcp.local")],
                &[
                    Rr::Aaaa("serveur.local", [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5]),
                    Rr::A("serveur.local", [10, 0, 0, 5]),
                    Rr::Srv("Serveur._ssh._tcp.local", 22, "serveur.local"),
                    Rr::Txt("Serveur._ssh._tcp.local", &[]),
                ],
            ),
            SRC,
        );
        assert!(asked.is_empty());
        let service = &browser.services()[0];
        assert_eq!(service.addresses[0], IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)));
        assert!(service.addresses[1].is_ipv6());
        assert_eq!(service.host.as_deref(), Some("serveur.local"));
    }

    #[test]
    fn without_any_address_the_responder_stands_in_and_unrelated_records_are_ignored() {
        let mut browser = Browser::default();
        feed(&mut browser, response(&[Rr::Ptr("_airplay._tcp.local", "Salon._airplay._tcp.local"), Rr::Ptr("_airplay._tcp.local", "pas un service")], &[Rr::A("autre.local", [1, 2, 3, 4])]), SRC);
        let services = browser.services();
        assert_eq!(services.len(), 1);
        assert_eq!(services[0].addresses, vec![SRC]);
        assert_eq!(services[0].port, None);
        // Une instance dont le type ne correspond pas au nom pointé est refusée.
        let mut browser = Browser::default();
        feed(&mut browser, response(&[Rr::Ptr("_ipp._tcp.local", "Faux._http._tcp.local")], &[]), SRC);
        assert!(browser.services().is_empty());
    }

    #[test]
    fn queries_from_other_machines_are_not_taken_for_answers_and_limits_hold() {
        let mut browser = Browser::default();
        let mut query = response(&[Rr::Ptr("_ipp._tcp.local", "Bureau._ipp._tcp.local")], &[]);
        query[2] = 0; // une question de plus sur le réseau, pas une réponse
        assert!(browser.learn(&dns::parse(&query).unwrap(), SRC).is_empty());
        assert!(browser.services().is_empty());
        for i in 0..(MAX_INSTANCES + 50) {
            let name: &'static str = Box::leak(format!("n{i}._x._tcp.local").into_boxed_str());
            browser.learn(&dns::parse(&response(&[Rr::Ptr("_x._tcp.local", name)], &[])).unwrap(), SRC);
        }
        assert_eq!(browser.services().len(), MAX_INSTANCES);
    }

    /// Faux appareil : répond par unicast à chaque question, comme un vrai répondeur mDNS face à un client « simple ».
    fn fake_device() -> (SocketAddr, std::thread::JoinHandle<()>) {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.set_read_timeout(Some(Duration::from_millis(3500))).unwrap();
        let address = socket.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            let mut buffer = [0u8; 2000];
            while let Ok((n, from)) = socket.recv_from(&mut buffer) {
                for (name, kind) in questions(&buffer[..n]) {
                    let answer = match (name.as_str(), kind) {
                        ("_services._dns-sd._udp.local", dns::TYPE_PTR) => response(&[Rr::Ptr("_services._dns-sd._udp.local", "_ipp._tcp.local"), Rr::Ptr("_services._dns-sd._udp.local", "_ssh._tcp.local")], &[]),
                        // Le type IPP répond tout d'un coup ; le type SSH ne donne que le nom, il faudra compléter.
                        ("_ipp._tcp.local", dns::TYPE_PTR) => response(
                            &[Rr::Ptr("_ipp._tcp.local", "Bureau._ipp._tcp.local")],
                            &[Rr::Srv("Bureau._ipp._tcp.local", 631, "imprimante.local"), Rr::Txt("Bureau._ipp._tcp.local", &["ty=HP LaserJet", "rp=ipp/print"]), Rr::A("imprimante.local", [192, 168, 1, 55])],
                        ),
                        ("_ssh._tcp.local", dns::TYPE_PTR) => response(&[Rr::Ptr("_ssh._tcp.local", "Serveur.maison._ssh._tcp.local")], &[]),
                        ("serveur.maison._ssh._tcp.local", dns::TYPE_SRV) => response(&[Rr::Srv("Serveur.maison._ssh._tcp.local", 22, "serveur.local")], &[]),
                        ("serveur.local", dns::TYPE_A) => response(&[Rr::A("serveur.local", [192, 168, 1, 60])], &[]),
                        _ => continue,
                    };
                    let _ = socket.send_to(&answer, from);
                }
            }
        });
        (address, handle)
    }

    #[test]
    fn a_whole_scan_against_a_fake_device_finds_both_services() {
        let (address, device) = fake_device();
        let endpoints = net::endpoints(255, true).unwrap();
        let started = std::time::Instant::now();
        let found = scan(&endpoints, address, Duration::from_secs(6)).unwrap();
        assert!(started.elapsed() < Duration::from_secs(5), "l'écoute doit s'arrêter d'elle-même une fois tout reçu : {:?}", started.elapsed());
        assert_eq!(found.types, 2);
        let mut services = found.services;
        services.sort_by(|a, b| a.kind.cmp(&b.kind));
        assert_eq!(services.len(), 2);
        assert_eq!((services[0].name.as_str(), services[0].kind.as_str(), services[0].port), ("Bureau", "_ipp._tcp", Some(631)));
        assert_eq!(services[0].addresses, vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 55))]);
        assert_eq!(services[0].txt[0], ("ty".to_string(), "HP LaserJet".to_string()));
        assert_eq!((services[1].name.as_str(), services[1].kind.as_str(), services[1].port), ("Serveur.maison", "_ssh._tcp", Some(22)));
        assert_eq!(services[1].addresses, vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 60))]);
        drop(device); // le faux appareil s'arrête seul à la fin de son délai de lecture
    }

    #[test]
    fn a_silent_network_gives_an_empty_result_not_an_error() {
        let silent = UdpSocket::bind("127.0.0.1:0").unwrap();
        let endpoints = net::endpoints(255, true).unwrap();
        let found = scan(&endpoints, silent.local_addr().unwrap(), Duration::from_millis(1500)).unwrap();
        assert!(found.services.is_empty());
        assert_eq!(found.types, 0);
    }
}
