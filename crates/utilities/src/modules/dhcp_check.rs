//! « Détecteur de serveurs DHCP » : envoie une demande DHCP (DISCOVER) en diffusion et liste tous les serveurs qui répondent
//! avec ce qu'ils proposent (adresse, passerelle, DNS, durée du bail). Plusieurs réponses, ou un serveur inattendu, trahissent
//! un DHCP pirate (routeur branché par erreur, box de bureau, attaque). On ne demande jamais l'adresse proposée (pas de REQUEST) :
//! aucun bail n'est pris, la configuration de cette machine ne change pas.
//! Écoute sur le port UDP 68 : droits administrateur nécessaires sous Linux et macOS.

use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use multitool_core::i18n::tr;
use multitool_core::tf;
use multitool_core::{Field, Grid, Input, Output, Utility, UtilityError, UtilityInfo};
use serde_json::json;
use socket2::{Domain, Protocol, Socket, Type};

/// Enregistre l'utilitaire dans le catalogue.
pub fn register(registry: &mut multitool_core::Registry) {
    registry.register(Box::new(DhcpCheck));
}

/// Utilitaire « Détecteur de serveurs DHCP » : sonde le réseau local et signale les serveurs
/// non autorisés ou en double.
pub struct DhcpCheck;

/// « Magic cookie » DHCP (0x63825363) : marque le début des options dans un paquet BOOTP.
const MAGIC: [u8; 4] = [99, 130, 83, 99];

impl Utility for DhcpCheck {
    /// Fiche de l'outil dans le catalogue (catégorie « Réseau », rang 60).
    fn info(&self) -> UtilityInfo {
        UtilityInfo::new(
            "dhcp_check",
            tr("Détecteur de serveurs DHCP", "DHCP server detector"),
            tr("Liste les serveurs DHCP qui répondent sur le réseau local et repère un serveur pirate ou en double.", "Lists the DHCP servers that answer on the local network and spots a rogue or duplicate server."),
            "Réseau",
        ).watchable().order(60)
    }

    /// Formulaire : durée d'écoute (2 à 30 s), liste facultative des serveurs autorisés et
    /// adresse IPv4 locale facultative pour choisir l'interface à tester.
    fn fields(&self) -> Vec<Field> {
        vec![
            Field::number("wait", tr("Durée d'écoute (secondes)", "Listening time (seconds)")).default_value(json!(5)).range(2.0, 30.0),
            Field::text("known", tr("Serveurs DHCP autorisés (facultatif)", "Authorized DHCP servers (optional)")).placeholder(tr("192.168.1.1, 192.168.1.2 : les autres seront signalés", "192.168.1.1, 192.168.1.2: any others will be flagged")).optional().advanced(),
            Field::text("local", tr("Adresse IPv4 de cette machine sur le réseau à tester (facultatif)", "IPv4 address of this machine on the network to test (optional)")).placeholder(tr("vide = interface par défaut", "empty = default interface")).optional().advanced(),
        ]
    }

    /// Envoie un DISCOVER en diffusion (port 68 → 67) et présente les offres reçues. La durée est
    /// ramenée à 2–30 s ; une adresse locale ou une liste d'autorisés invalide donne `InvalidInput`,
    /// une erreur réseau ou de droits donne `Failed`.
    fn run(&self, input: &Input) -> Result<Output, UtilityError> {
        let wait = Duration::from_secs(input.number("wait").unwrap_or(5.0).clamp(2.0, 30.0) as u64);
        let known = parse_known(&input.string("known")).map_err(UtilityError::InvalidInput)?;
        let local = input.string("local");
        let local_ip = if local.trim().is_empty() {
            Ipv4Addr::UNSPECIFIED
        } else {
            local.trim().parse::<Ipv4Addr>().map_err(|_| UtilityError::InvalidInput(tr("Adresse locale invalide : saisissez une adresse IPv4 comme 192.168.1.20.", "Invalid local address: enter an IPv4 address such as 192.168.1.20.").into()))?
        };
        let offers = probe(SocketAddr::from((local_ip, 68)), SocketAddr::from((Ipv4Addr::BROADCAST, 67)), wait).map_err(UtilityError::Failed)?;
        Ok(render(&offers, &known))
    }
}

/// Lit la liste des serveurs autorisés (séparés par virgule, point-virgule ou espace).
/// Texte vide : liste vide. Une entrée qui n'est pas une IPv4 renvoie un message d'erreur la citant.
pub fn parse_known(text: &str) -> Result<Vec<Ipv4Addr>, String> {
    text.split([',', ';', ' '])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.parse::<Ipv4Addr>().map_err(|_| tf!("« {s} » n'est pas une adresse IPv4 valide.", "“{s}” is not a valid IPv4 address.")))
        .collect()
}

#[derive(Debug, Clone, PartialEq, Eq)]
/// Offre (OFFER) ou accusé (ACK) DHCP décodé, avec les options utiles à l'affichage.
pub struct Offer {
    /// Adresse d'où est venue la réponse.
    pub source: Option<Ipv4Addr>,
    /// Identifiant du serveur (option 54), sinon l'adresse source.
    pub server: Option<Ipv4Addr>,
    /// Adresse proposée au client (champ `yiaddr`).
    pub offered: Ipv4Addr,
    /// Masque de sous-réseau (option 1).
    pub mask: Option<Ipv4Addr>,
    /// Passerelles (option 3).
    pub routers: Vec<Ipv4Addr>,
    /// Serveurs DNS (option 6).
    pub dns: Vec<Ipv4Addr>,
    /// Nom de domaine (option 15).
    pub domain: Option<String>,
    /// Durée du bail en secondes (option 51).
    pub lease: Option<u32>,
    /// Type de message (option 53) : 2 = OFFER, 5 = ACK.
    pub message_type: u8,
}

/// Génère un identifiant de transaction et une adresse MAC factice pour cette sonde, à partir de
/// l'heure et du PID (pas de hasard cryptographique : seule l'unicité entre deux sondes compte).
/// Le 1er octet 0x02 marque une adresse « administrée localement », jamais celle d'une vraie carte.
fn xid_and_mac() -> (u32, [u8; 6]) {
    // Troncature volontaire des nanosecondes en u64 : on ne garde que les bits de poids faible, les plus variables.
    let t = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(1) as u64;
    let mix = t ^ (u64::from(std::process::id()) << 32) ^ 0x9E37_79B9_7F4A_7C15;
    let x = mix.wrapping_mul(0x2545_F491_4F6C_DD1D);
    let mac = [0x02, (x >> 8) as u8, (x >> 16) as u8, (x >> 24) as u8, (x >> 32) as u8, (x >> 40) as u8]; // 02 : adresse administrée localement
    ((x >> 16) as u32, mac)
}

/// Construit le paquet DHCPDISCOVER (BOOTP de 300 octets) pour `xid` et `mac` : entête fixe de
/// 240 octets, puis options 53 (type), 61 (identifiant client) et 55 (paramètres demandés).
pub fn build_discover(xid: u32, mac: [u8; 6]) -> Vec<u8> {
    let mut p = vec![0u8; 240];
    p[0] = 1; // BOOTREQUEST
    p[1] = 1; // Ethernet
    // Longueur de l'adresse matérielle : 6 octets.
    p[2] = 6;
    p[4..8].copy_from_slice(&xid.to_be_bytes());
    p[10] = 0x80; // drapeau « répondre en diffusion » : le serveur n'a pas besoin de nous connaître
    p[28..34].copy_from_slice(&mac);
    p[236..240].copy_from_slice(&MAGIC);
    p.extend_from_slice(&[53, 1, 1]); // DHCPDISCOVER
    p.extend_from_slice(&[61, 7, 1]);
    p.extend_from_slice(&mac);
    // Options réclamées : masque, passerelle, DNS, domaine, diffusion, NTP, bail, identifiant du serveur.
    p.extend_from_slice(&[55, 8, 1, 3, 6, 15, 28, 42, 51, 54]); // paramètres demandés
    p.push(255);
    // Certains serveurs ignorent les trames BOOTP de moins de 300 octets.
    while p.len() < 300 {
        p.push(0);
    }
    p
}

/// Lit une IPv4 dans les 4 premiers octets de `b` ; `None` s'il y en a moins de 4.
fn ip4(b: &[u8]) -> Option<Ipv4Addr> {
    (b.len() >= 4).then(|| Ipv4Addr::new(b[0], b[1], b[2], b[3]))
}

/// Lit une suite d'IPv4 (4 octets chacune) ; les octets restants incomplets sont ignorés.
fn ip_list(b: &[u8]) -> Vec<Ipv4Addr> {
    b.chunks_exact(4).map(|c| Ipv4Addr::new(c[0], c[1], c[2], c[3])).collect()
}

/// Décode une réponse (OFFER ou ACK) à notre `xid` ; `None` pour tout autre paquet.
pub fn parse_reply(data: &[u8], xid: u32, mac: [u8; 6]) -> Option<Offer> {
    if data.len() < 241 || data[0] != 2 || data[236..240] != MAGIC || data[4..8] != xid.to_be_bytes() || data[28..34] != mac {
        return None;
    }
    let mut offer = Offer { source: None, server: None, offered: ip4(&data[16..20])?, mask: None, routers: Vec::new(), dns: Vec::new(), domain: None, lease: None, message_type: 0 };
    let mut i = 240;
    while i < data.len() {
        let code = data[i];
        if code == 255 {
            break;
        }
        if code == 0 {
            i += 1;
            continue;
        }
        let len = *data.get(i + 1)? as usize;
        let value = data.get(i + 2..i + 2 + len)?;
        match code {
            53 => offer.message_type = *value.first()?,
            54 => offer.server = ip4(value),
            1 => offer.mask = ip4(value),
            3 => offer.routers = ip_list(value),
            6 => offer.dns = ip_list(value),
            15 => offer.domain = Some(String::from_utf8_lossy(value).trim_end_matches('\0').to_string()).filter(|s| !s.is_empty()),
            51 => offer.lease = value.get(..4).map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]])),
            _ => {}
        }
        i += 2 + len;
    }
    matches!(offer.message_type, 2 | 5).then_some(offer)
}

/// Envoie un DISCOVER à `dest` depuis `local` et recueille pendant `wait` toutes les réponses.
pub fn probe(local: SocketAddr, dest: SocketAddr, wait: Duration) -> Result<Vec<Offer>, String> {
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).map_err(|e| tf!("Socket impossible : {e}", "Cannot create the socket: {e}"))?;
    socket.set_reuse_address(true).ok();
    socket.set_broadcast(true).map_err(|e| tf!("Diffusion impossible : {e}", "Cannot broadcast: {e}"))?;
    socket.bind(&local.into()).map_err(|e| match e.kind() {
        std::io::ErrorKind::PermissionDenied => tr("Droits insuffisants : l'écoute du port 68 demande les droits administrateur (lancez Multitool en tant qu'administrateur, ou avec sudo sous Linux et macOS).", "Insufficient rights: listening on port 68 requires administrator rights (run Multitool as administrator, or with sudo on Linux and macOS).").to_string(),
        std::io::ErrorKind::AddrInUse => tr("Le port UDP 68 est déjà utilisé par un programme qui refuse de le partager.", "UDP port 68 is already used by a program that refuses to share it.").to_string(),
        std::io::ErrorKind::AddrNotAvailable => tr("Cette adresse locale n'existe pas sur cette machine.", "This local address does not exist on this machine.").to_string(),
        _ => tf!("Écoute impossible sur le port {} : {e}", "Cannot listen on port {}: {e}", local.port()),
    })?;
    let socket: UdpSocket = socket.into();
    socket.set_read_timeout(Some(Duration::from_millis(200))).map_err(|e| e.to_string())?;
    let (xid, mac) = xid_and_mac();
    let packet = build_discover(xid, mac);
    let start = Instant::now();
    let mut resent = false;
    let mut found: Vec<Offer> = Vec::new();
    socket.send_to(&packet, dest).map_err(|e| tf!("Envoi impossible (pas de réseau ?) : {e}", "Cannot send (no network?): {e}"))?;
    let mut buf = [0u8; 1500];
    while start.elapsed() < wait {
        if !resent && start.elapsed() > wait / 2 {
            let _ = socket.send_to(&packet, dest); // une seconde chance si le premier paquet s'est perdu
            resent = true;
        }
        match socket.recv_from(&mut buf) {
            Ok((n, from)) => {
                if let Some(mut offer) = parse_reply(&buf[..n], xid, mac) {
                    if let SocketAddr::V4(v4) = from {
                        offer.source = Some(*v4.ip());
                    }
                    let identity = (offer.server.or(offer.source), offer.offered);
                    if !found.iter().any(|o| (o.server.or(o.source), o.offered) == identity) {
                        found.push(offer);
                    }
                }
            }
            // Sous Windows, l'ICMP « port inaccessible » d'un envoi précédent (ex. le renvoi du DISCOVER vers une
            // adresse qui n'écoute pas) fait échouer la lecture suivante avec « connexion réinitialisée » (10054) :
            // ce n'est pas une panne, on continue d'écouter.
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::ConnectionRefused
                ) => {}
            Err(e) => return Err(tf!("Lecture impossible : {e}", "Cannot read: {e}")),
        }
    }
    Ok(found)
}

/// Adresses séparées par des virgules, ou « — » si la liste est vide.
fn list(ips: &[Ipv4Addr]) -> String {
    if ips.is_empty() { "—".into() } else { ips.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ") }
}

/// Durée de bail lisible : jours entiers, sinon heures et minutes, sinon minutes.
fn lease_text(secs: u32) -> String {
    match secs {
        s if s >= 86_400 && s % 86_400 == 0 => tf!("{} jour(s)", "{} day(s)", s / 86_400),
        s if s >= 3600 => format!("{} h {:02} min", s / 3600, s % 3600 / 60),
        s => format!("{} min", s / 60),
    }
}

/// Met en forme les offres reçues : résumé, verdict (alerte si un serveur n'est pas dans `known`,
/// attention s'il y a plusieurs serveurs, sinon information) et tableau détaillé.
/// `known` vide : aucun contrôle d'autorisation, les serveurs sont « non vérifiés ».
pub fn render(offers: &[Offer], known: &[Ipv4Addr]) -> Output {
    let identity = |o: &Offer| o.server.or(o.source);
    let servers: Vec<Option<Ipv4Addr>> = {
        let mut v: Vec<Option<Ipv4Addr>> = offers.iter().map(identity).collect();
        v.sort();
        v.dedup();
        v
    };
    let unknown: Vec<&Offer> = if known.is_empty() { Vec::new() } else { offers.iter().filter(|o| !identity(o).is_some_and(|s| known.contains(&s))).collect() };
    let verdict = if offers.is_empty() {
        tr("Aucun serveur DHCP n'a répondu.", "No DHCP server answered.").to_string()
    } else if !unknown.is_empty() {
        tf!("ALERTE : {} serveur(s) non autorisé(s) ont répondu ({}).", "ALERT: {} unauthorized server(s) answered ({}).", unknown.len(), list(&unknown.iter().filter_map(|o| identity(o)).collect::<Vec<_>>()))
    } else if servers.len() > 1 {
        tf!("ATTENTION : {} serveurs DHCP différents ont répondu. Sur un réseau simple, il ne devrait y en avoir qu'un : l'un d'eux est peut-être un routeur branché par erreur ou un serveur pirate.", "WARNING: {} different DHCP servers answered. On a simple network there should only be one: one of them may be a router plugged in by mistake or a rogue server.", servers.len())
    } else if known.is_empty() {
        tr("Un seul serveur a répondu. Renseignez les serveurs autorisés pour être alerté si un autre apparaît.", "Only one server answered. Fill in the authorized servers to be alerted if another one appears.").to_string()
    } else {
        tr("Un seul serveur a répondu, et il est autorisé.", "Only one server answered, and it is authorized.").to_string()
    };
    let summary = vec![
        (tr("Serveurs DHCP distincts", "Distinct DHCP servers").to_string(), servers.len().to_string()),
        (tr("Réponses reçues", "Replies received").to_string(), offers.len().to_string()),
        (tr("Verdict", "Verdict").to_string(), verdict),
    ];
    let mut grid = Grid::new(&[tr("Serveur", "Server"), tr("Statut", "Status"), tr("Adresse proposée", "Offered address"), tr("Masque", "Mask"), tr("Passerelle", "Gateway"), tr("Serveurs DNS", "DNS servers"), tr("Domaine", "Domain"), tr("Bail", "Lease")]);
    for o in offers {
        let server = identity(o);
        let status = if known.is_empty() {
            tr("non vérifié", "not checked")
        } else if server.is_some_and(|s| known.contains(&s)) {
            tr("autorisé", "authorized")
        } else {
            tr("NON AUTORISÉ", "NOT AUTHORIZED")
        };
        grid.push(vec![
            server.map(|s| s.to_string()).unwrap_or_else(|| tr("inconnu", "unknown").into()),
            status.into(),
            o.offered.to_string(),
            o.mask.map(|m| m.to_string()).unwrap_or_else(|| "—".into()),
            list(&o.routers),
            list(&o.dns),
            o.domain.clone().unwrap_or_else(|| "—".into()),
            o.lease.map(lease_text).unwrap_or_else(|| "—".into()),
        ]);
    }
    let mut out = Output::table(summary);
    if offers.is_empty() {
        out.text = tr("Pas de réponse dans le temps imparti. Causes possibles : réseau sans DHCP (adresses fixes), pare-feu qui bloque le port UDP 68, ou mauvaise interface (renseignez l'adresse IPv4 de cette machine sur le réseau à tester). Un réseau sans réponse n'est pas une preuve d'absence de serveur.", "No reply within the time allowed. Possible causes: a network without DHCP (fixed addresses), a firewall blocking UDP port 68, or the wrong interface (fill in the IPv4 address of this machine on the network to test). No reply is not proof that there is no server.").into();
        out
    } else {
        out.with_grid(grid).with_text(tr("Cet outil ne prend aucun bail : les adresses proposées sont simplement ignorées par cette machine.", "This tool does not take any lease: the offered addresses are simply ignored by this machine."))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;

    const MAC: [u8; 6] = [2, 1, 2, 3, 4, 5];

    fn build_offer(xid: u32, mac: [u8; 6], offered: Ipv4Addr, server: Ipv4Addr, router: Ipv4Addr) -> Vec<u8> {
        let mut p = vec![0u8; 240];
        p[0] = 2;
        p[1] = 1;
        p[2] = 6;
        p[4..8].copy_from_slice(&xid.to_be_bytes());
        p[16..20].copy_from_slice(&offered.octets());
        p[28..34].copy_from_slice(&mac);
        p[236..240].copy_from_slice(&MAGIC);
        p.extend_from_slice(&[53, 1, 2, 54, 4]);
        p.extend_from_slice(&server.octets());
        p.extend_from_slice(&[1, 4, 255, 255, 255, 0, 3, 4]);
        p.extend_from_slice(&router.octets());
        p.extend_from_slice(&[6, 8, 1, 1, 1, 1, 8, 8, 8, 8, 15, 5]);
        p.extend_from_slice(b"lan.t");
        p.extend_from_slice(&[51, 4, 0, 1, 81, 128, 255]); // bail de 86400 s
        p
    }

    #[test]
    fn the_discover_packet_is_well_formed() {
        let p = build_discover(0xDEAD_BEEF, MAC);
        assert_eq!(p.len(), 300);
        assert_eq!(&p[0..3], &[1, 1, 6]);
        assert_eq!(&p[4..8], &0xDEAD_BEEFu32.to_be_bytes());
        assert_eq!(p[10], 0x80);
        assert_eq!(&p[28..34], &MAC);
        assert_eq!(&p[236..240], &MAGIC);
        assert_eq!(&p[240..243], &[53, 1, 1]);
        assert!(p.contains(&255));
    }

    #[test]
    fn an_offer_is_decoded() {
        let p = build_offer(7, MAC, Ipv4Addr::new(192, 168, 1, 50), Ipv4Addr::new(192, 168, 1, 1), Ipv4Addr::new(192, 168, 1, 1));
        let o = parse_reply(&p, 7, MAC).unwrap();
        assert_eq!(o.offered, Ipv4Addr::new(192, 168, 1, 50));
        assert_eq!(o.server, Some(Ipv4Addr::new(192, 168, 1, 1)));
        assert_eq!(o.mask, Some(Ipv4Addr::new(255, 255, 255, 0)));
        assert_eq!(o.routers, vec![Ipv4Addr::new(192, 168, 1, 1)]);
        assert_eq!(o.dns, vec![Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(8, 8, 8, 8)]);
        assert_eq!(o.domain.as_deref(), Some("lan.t"));
        assert_eq!(o.lease, Some(86_400));
        assert_eq!(o.message_type, 2);
    }

    #[test]
    fn foreign_or_broken_packets_are_ignored() {
        let good = build_offer(7, MAC, Ipv4Addr::new(10, 0, 0, 5), Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(10, 0, 0, 1));
        assert!(parse_reply(&good, 8, MAC).is_none(), "autre xid");
        assert!(parse_reply(&good, 7, [2, 9, 9, 9, 9, 9]).is_none(), "autre machine");
        let mut request = good.clone();
        request[0] = 1;
        assert!(parse_reply(&request, 7, MAC).is_none(), "ce n'est pas une réponse");
        let mut no_cookie = good.clone();
        no_cookie[236] = 0;
        assert!(parse_reply(&no_cookie, 7, MAC).is_none());
        assert!(parse_reply(&good[..100], 7, MAC).is_none(), "trop court");
        let mut truncated = good[..245].to_vec();
        truncated.extend_from_slice(&[54, 200]); // longueur d'option qui dépasse le paquet
        assert!(parse_reply(&truncated, 7, MAC).is_none());
        let mut nak = good;
        nak[242] = 6; // DHCPNAK
        assert!(parse_reply(&nak, 7, MAC).is_none());
    }

    #[test]
    fn known_servers_are_parsed() {
        assert_eq!(parse_known("192.168.1.1, 192.168.1.2;10.0.0.1").unwrap().len(), 3);
        assert!(parse_known("").unwrap().is_empty());
        assert!(parse_known("192.168.1.1, abc").unwrap_err().contains("abc"));
    }

    /// Faux serveur(s) DHCP sur la boucle locale : répond au DISCOVER reçu, avec le nombre d'offres demandé.
    fn fake_servers(servers: &[(Ipv4Addr, Ipv4Addr)]) -> (SocketAddr, thread::JoinHandle<()>) {
        let main = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = main.local_addr().unwrap();
        let servers = servers.to_vec();
        let handle = thread::spawn(move || {
            main.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut buf = [0u8; 1500];
            let (n, from) = main.recv_from(&mut buf).unwrap();
            let d = &buf[..n];
            assert_eq!(d[0], 1);
            assert_eq!(&d[236..240], &MAGIC);
            assert_eq!(&d[240..243], &[53, 1, 1], "DHCPDISCOVER attendu");
            let xid = u32::from_be_bytes([d[4], d[5], d[6], d[7]]);
            let mut mac = [0u8; 6];
            mac.copy_from_slice(&d[28..34]);
            for (server, offered) in servers {
                let other = UdpSocket::bind("127.0.0.1:0").unwrap();
                other.send_to(&build_offer(xid, mac, offered, server, server), from).unwrap();
            }
            // Un paquet qui n'est pas pour nous : doit être ignoré.
            main.send_to(b"bruit", from).unwrap();
        });
        (addr, handle)
    }

    #[test]
    fn a_single_server_is_found_over_the_network() {
        let (dest, handle) = fake_servers(&[(Ipv4Addr::new(192, 168, 1, 1), Ipv4Addr::new(192, 168, 1, 50))]);
        let offers = probe("127.0.0.1:0".parse().unwrap(), dest, Duration::from_millis(1500)).unwrap();
        handle.join().unwrap();
        assert_eq!(offers.len(), 1);
        assert_eq!(offers[0].server, Some(Ipv4Addr::new(192, 168, 1, 1)));
        assert_eq!(offers[0].source, Some(Ipv4Addr::LOCALHOST));
        let out = render(&offers, &[Ipv4Addr::new(192, 168, 1, 1)]);
        assert!(out.table.iter().any(|e| e.label == "Verdict" && e.value.contains("autorisé")));
        assert!(out.grid.unwrap().rows[0][1] == "autorisé");
    }

    #[test]
    fn a_rogue_second_server_raises_an_alert() {
        let (dest, handle) = fake_servers(&[(Ipv4Addr::new(192, 168, 1, 1), Ipv4Addr::new(192, 168, 1, 50)), (Ipv4Addr::new(192, 168, 1, 77), Ipv4Addr::new(192, 168, 1, 99))]);
        let offers = probe("127.0.0.1:0".parse().unwrap(), dest, Duration::from_millis(1500)).unwrap();
        handle.join().unwrap();
        assert_eq!(offers.len(), 2);
        let without_list = render(&offers, &[]);
        assert!(without_list.table.iter().any(|e| e.label == "Verdict" && e.value.starts_with("ATTENTION")));
        let with_list = render(&offers, &[Ipv4Addr::new(192, 168, 1, 1)]);
        let verdict = with_list.table.iter().find(|e| e.label == "Verdict").unwrap();
        assert!(verdict.value.starts_with("ALERTE") && verdict.value.contains("192.168.1.77"), "{}", verdict.value);
        let rows = with_list.grid.unwrap().rows;
        assert!(rows.iter().any(|r| r[0] == "192.168.1.77" && r[1] == "NON AUTORISÉ"));
        assert!(rows.iter().any(|r| r[0] == "192.168.1.1" && r[1] == "autorisé"));
    }

    #[test]
    fn silence_is_explained() {
        let quiet = UdpSocket::bind("127.0.0.1:0").unwrap();
        let offers = probe("127.0.0.1:0".parse().unwrap(), quiet.local_addr().unwrap(), Duration::from_millis(600)).unwrap();
        assert!(offers.is_empty());
        let out = render(&offers, &[]);
        assert!(out.text.contains("Pas de réponse"));
        assert!(out.grid.is_none());
    }

    #[test]
    fn lease_durations_are_readable() {
        assert_eq!(lease_text(86_400), "1 jour(s)");
        assert_eq!(lease_text(7200), "2 h 00 min");
        assert_eq!(lease_text(900), "15 min");
    }

    #[test]
    fn two_probes_do_not_share_identifiers() {
        let a = xid_and_mac();
        thread::sleep(Duration::from_millis(2));
        let b = xid_and_mac();
        assert_ne!(a.0, b.0);
        assert_eq!(a.1[0], 0x02);
    }
}
