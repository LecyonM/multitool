//! Envoi de paquets UDP de découverte (multicast) sur chaque carte réseau et écoute des réponses envoyées en direct.
//!
//! Une prise par adresse IPv4 de la machine, liée à cette adresse (port choisi par le système) : la réponse revient en
//! direct vers ce port, comme pour n'importe quel client DNS ou SSDP. La vraie destination (groupe multicast) peut être
//! remplacée pour les essais : la prise est alors unique et on parle à une adresse locale.

use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use multitool_core::i18n::tr;
use multitool_core::tf;
use socket2::{Domain, Protocol, Socket, Type};

/// Plus gros paquet lu (un datagramme UDP fait 64 Kio au plus, mais ces protocoles restent sous la MTU).
const BUFFER: usize = 9000;

pub struct Packet {
    pub data: Vec<u8>,
    pub from: SocketAddr,
}

pub struct Endpoint {
    socket: UdpSocket,
    /// « Ethernet (192.168.1.20) »
    pub name: String,
}

/// Adresses IPv4 des cartes réseau utilisables : ni boucle locale, ni adresse vide, sans doublon.
pub fn local_interfaces() -> Vec<(String, Ipv4Addr)> {
    let mut found: Vec<(String, Ipv4Addr)> = Vec::new();
    for interface in if_addrs::get_if_addrs().unwrap_or_default() {
        if let if_addrs::IfAddr::V4(v4) = interface.addr {
            let ip = v4.ip;
            if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() || ip.is_broadcast() || found.iter().any(|(_, known)| *known == ip) {
                continue;
            }
            found.push((interface.name, ip));
        }
    }
    found
}

fn bind(ip: Ipv4Addr, ttl: u32) -> std::io::Result<UdpSocket> {
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_multicast_if_v4(&ip)?;
    socket.set_multicast_ttl_v4(ttl)?;
    socket.set_multicast_loop_v4(true)?;
    socket.bind(&SocketAddr::new(ip.into(), 0).into())?;
    socket.set_read_timeout(Some(Duration::from_millis(100)))?;
    Ok(socket.into())
}

/// Prises prêtes à émettre : une par carte réseau ; avec `local_test`, une seule, qui parle à n'importe quelle adresse locale.
pub fn endpoints(ttl: u32, local_test: bool) -> Result<Vec<Endpoint>, String> {
    if local_test {
        let socket = UdpSocket::bind("0.0.0.0:0").map_err(|e| tf!("prise UDP impossible : {e}", "UDP socket impossible: {e}"))?;
        socket.set_read_timeout(Some(Duration::from_millis(100))).map_err(|e| e.to_string())?;
        return Ok(vec![Endpoint { socket, name: tr("essai local", "local test").to_string() }]);
    }
    let mut endpoints = Vec::new();
    for (name, ip) in local_interfaces() {
        if let Ok(socket) = bind(ip, ttl) {
            endpoints.push(Endpoint { socket, name: format!("{name} ({ip})") });
        }
    }
    if endpoints.is_empty() {
        return Err(tr("Aucune carte réseau n'a d'adresse IPv4 utilisable : connectez la machine à un réseau (câble ou Wi-Fi) puis recommencez.", "No network card has a usable IPv4 address: connect the machine to a network (cable or Wi-Fi) and try again.").to_string());
    }
    Ok(endpoints)
}

/// Quand s'arrêter avant la fin : après `min_run`, dès que plus rien n'arrive depuis `idle`.
#[derive(Clone, Copy)]
pub struct Pace {
    pub min_run: Duration,
    pub idle: Duration,
}

fn send_all(endpoints: &[Endpoint], dest: SocketAddr, packet: &[u8]) -> Result<(), String> {
    let mut last = None;
    let mut sent = false;
    for endpoint in endpoints {
        match endpoint.socket.send_to(packet, dest) {
            Ok(_) => sent = true,
            Err(error) => last = Some(error.to_string()),
        }
    }
    if sent {
        Ok(())
    } else {
        Err(last.unwrap_or_else(|| tr("aucune prise", "no socket").to_string()))
    }
}

/// Envoie les paquets prévus (`(décalage, paquet)`), écoute pendant `duration` et passe chaque paquet reçu à `on_packet`,
/// qui renvoie d'éventuels paquets à envoyer aussitôt. Erreur seulement si **rien** n'a pu partir sur aucune carte.
pub fn exchange(
    endpoints: &[Endpoint],
    dest: SocketAddr,
    schedule: &[(Duration, Vec<u8>)],
    duration: Duration,
    pace: Option<Pace>,
    mut on_packet: impl FnMut(Packet) -> Vec<Vec<u8>>,
) -> Result<(), String> {
    let start = Instant::now();
    let stop = AtomicBool::new(false);
    let (tx, rx) = mpsc::channel::<Packet>();
    let mut sent_any = false;
    let mut last_error = None;
    let mut next = 0;
    let mut last_packet = start;
    std::thread::scope(|scope| {
        for endpoint in endpoints {
            let tx = tx.clone();
            let stop = &stop;
            scope.spawn(move || {
                let mut buffer = vec![0u8; BUFFER];
                while !stop.load(Ordering::Relaxed) {
                    match endpoint.socket.recv_from(&mut buffer) {
                        Ok((n, from)) => {
                            if tx.send(Packet { data: buffer[..n].to_vec(), from }).is_err() {
                                break;
                            }
                        }
                        Err(_) => continue, // délai de lecture écoulé (ou « connexion refusée » signalée par Windows) : on boucle
                    }
                }
            });
        }
        drop(tx);
        loop {
            while next < schedule.len() && start.elapsed() >= schedule[next].0 {
                match send_all(endpoints, dest, &schedule[next].1) {
                    Ok(()) => sent_any = true,
                    Err(why) => last_error = Some(why),
                }
                next += 1;
            }
            let elapsed = start.elapsed();
            if elapsed >= duration {
                break;
            }
            if let Some(pace) = pace {
                if next >= schedule.len() && elapsed >= pace.min_run && last_packet.elapsed() >= pace.idle {
                    break;
                }
            }
            match rx.recv_timeout(Duration::from_millis(40).min(duration - elapsed)) {
                Ok(packet) => {
                    last_packet = Instant::now();
                    for reply in on_packet(packet) {
                        if send_all(endpoints, dest, &reply).is_ok() {
                            sent_any = true;
                        }
                    }
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }
        stop.store(true, Ordering::Relaxed);
    });
    if sent_any || schedule.is_empty() {
        Ok(())
    } else {
        Err(last_error.unwrap_or_else(|| tr("envoi impossible", "cannot send").to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packets_sent_to_a_local_responder_come_back_and_the_followups_are_sent() {
        let responder = UdpSocket::bind("127.0.0.1:0").unwrap();
        responder.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let address = responder.local_addr().unwrap();
        let thread = std::thread::spawn(move || {
            let mut buffer = [0u8; 100];
            let (n, from) = responder.recv_from(&mut buffer).unwrap();
            assert_eq!(&buffer[..n], b"question");
            responder.send_to(b"reponse", from).unwrap();
            let (n, _) = responder.recv_from(&mut buffer).unwrap();
            assert_eq!(&buffer[..n], b"suite"); // la réponse a déclenché un second envoi
        });
        let endpoints = endpoints(1, true).unwrap();
        let mut seen = Vec::new();
        let started = Instant::now();
        exchange(&endpoints, address, &[(Duration::ZERO, b"question".to_vec())], Duration::from_secs(3), Some(Pace { min_run: Duration::from_millis(200), idle: Duration::from_millis(300) }), |packet| {
            seen.push(packet.data);
            vec![b"suite".to_vec()]
        })
        .unwrap();
        thread.join().unwrap();
        assert_eq!(seen, vec![b"reponse".to_vec()]);
        assert!(started.elapsed() < Duration::from_secs(2), "l'écoute doit s'arrêter dès que plus rien n'arrive");
    }

    #[test]
    fn listening_lasts_the_whole_duration_without_pace() {
        let endpoints = endpoints(1, true).unwrap();
        let started = Instant::now();
        exchange(&endpoints, "127.0.0.1:9".parse().unwrap(), &[], Duration::from_millis(400), None, |_| Vec::new()).unwrap();
        assert!(started.elapsed() >= Duration::from_millis(400));
    }

    #[test]
    fn local_interfaces_never_include_loopback_or_duplicates() {
        let list = local_interfaces();
        assert!(list.iter().all(|(_, ip)| !ip.is_loopback() && !ip.is_unspecified()));
        let mut ips: Vec<_> = list.iter().map(|(_, ip)| *ip).collect();
        let before = ips.len();
        ips.sort();
        ips.dedup();
        assert_eq!(before, ips.len());
    }
}
