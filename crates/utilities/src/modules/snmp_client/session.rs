//! Dialogue SNMP : envoi UDP, réponse correspondante, nouvelles tentatives, lecture d'une branche entière (« walk »).
//! Rien n'est jamais écrit sur l'équipement : seuls `GET`, `GETNEXT` et `GETBULK` sont émis.

use std::io::ErrorKind;
use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use super::ber::{Kind, Message, Oid, Pdu, Value};

use multitool_core::i18n::tr;
use multitool_core::tf;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Version {
    V1,
    V2c,
}

impl Version {
    fn number(self) -> i64 {
        match self {
            Version::V1 => 0,
            Version::V2c => 1,
        }
    }
}

/// Pourquoi une question n'a pas eu de réponse exploitable.
#[derive(Debug, Clone, PartialEq)]
pub enum Failure {
    /// Rien reçu : mauvaise adresse, SNMP désactivé, pare-feu, ou communauté refusée (un agent se tait quand elle est fausse).
    NoAnswer,
    /// L'agent a répondu par une erreur (`status` : code SNMP, `index` : variable concernée).
    Refused { status: i64, index: i64 },
    /// Autre problème (réseau, réponse illisible).
    Other(String),
}

impl Failure {
    pub fn explain(&self) -> String {
        match self {
            Failure::NoAnswer => tr("aucune réponse : vérifiez l'adresse, que SNMP est activé sur l'équipement, que le port UDP 161 n'est pas filtré, la version (v1 ou v2c) et la communauté (un agent ne répond pas quand elle est fausse)", "no reply: check the address, that SNMP is enabled on the device, that UDP port 161 is not filtered, the version (v1 or v2c) and the community (an agent does not answer when it is wrong)").into(),
            Failure::Refused { status, .. } => match status {
                1 => tr("réponse trop grande pour l'agent (tooBig)", "reply too large for the agent (tooBig)").into(),
                2 => tr("cet objet n'existe pas sur l'équipement (noSuchName)", "this object does not exist on the device (noSuchName)").into(),
                5 => tr("erreur interne de l'agent (genErr)", "internal agent error (genErr)").into(),
                6 | 16 => tr("accès refusé : cette communauté n'a pas le droit de lire cet objet", "access denied: this community is not allowed to read this object").into(),
                other => tf!("l'agent signale l'erreur SNMP {other}", "the agent reports SNMP error {other}"),
            },
            Failure::Other(text) => text.clone(),
        }
    }
}

fn io_failure(error: &std::io::Error) -> Failure {
    match error.kind() {
        // Le message ICMP « port injoignable » remonte en « connexion refusée » sous Linux et macOS, en « connexion
        // réinitialisée » (WSAECONNRESET, 10054) sous Windows.
        ErrorKind::ConnectionRefused | ErrorKind::ConnectionReset => Failure::Other(tr("l'équipement a répondu « port injoignable » : rien n'écoute en SNMP (UDP) sur ce port", "the device answered “port unreachable”: nothing is listening for SNMP (UDP) on this port").into()),
        _ => Failure::Other(tf!("erreur réseau : {error}", "network error: {error}")),
    }
}

/// Résultat d'une lecture de branche.
pub struct Walk {
    pub rows: Vec<(Oid, Value)>,
    /// Vrai si la lecture s'est arrêtée à la limite demandée alors qu'il y avait encore des lignes.
    pub truncated: bool,
}

pub struct Client {
    socket: UdpSocket,
    version: Version,
    community: Vec<u8>,
    timeout: Duration,
    retries: u32,
    next_id: i32,
}

/// Variables demandées par message (au-delà, la réponse risque de ne plus tenir dans un datagramme).
const PER_REQUEST: usize = 16;
/// Lignes demandées par `GETBULK`.
const BULK: i64 = 20;

impl Client {
    pub fn connect(peer: SocketAddr, version: Version, community: &str, timeout: Duration, retries: u32) -> Result<Client, String> {
        let bind = if peer.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
        let socket = UdpSocket::bind(bind).map_err(|e| tf!("impossible d'ouvrir un port UDP : {e}", "cannot open a UDP port: {e}"))?;
        socket.connect(peer).map_err(|e| tf!("adresse injoignable : {e}", "address unreachable: {e}"))?;
        // Identifiants de départ différents d'une exécution à l'autre : une réponse tardive d'un essai précédent est ignorée.
        let seed = SystemTime::now().duration_since(UNIX_EPOCH).map_or(1, |d| (d.subsec_nanos() & 0x3fff_ffff) as i32);
        Ok(Client { socket, version, community: community.as_bytes().to_vec(), timeout, retries, next_id: seed.max(1) })
    }

    fn exchange(&mut self, kind: Kind, error_status: i64, error_index: i64, bindings: Vec<(Oid, Value)>) -> Result<Vec<(Oid, Value)>, Failure> {
        self.next_id = if self.next_id >= i32::MAX - 1 { 1 } else { self.next_id + 1 };
        let id = self.next_id;
        let packet = Message { version: self.version.number(), community: self.community.clone(), pdu: Pdu { kind, request_id: id, error_status, error_index, bindings } }.encode();
        let mut buffer = vec![0u8; 65_535];
        for _ in 0..=self.retries {
            self.socket.send(&packet).map_err(|e| io_failure(&e))?;
            let deadline = Instant::now() + self.timeout;
            loop {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    break;
                }
                self.socket.set_read_timeout(Some(left)).map_err(|e| io_failure(&e))?;
                match self.socket.recv(&mut buffer) {
                    Ok(n) => {
                        // Réponse d'une autre question, ou paquet illisible : on attend la bonne.
                        let Ok(reply) = Message::decode(&buffer[..n]) else { continue };
                        if reply.pdu.request_id != id || reply.pdu.kind != Kind::Response {
                            continue;
                        }
                        if reply.pdu.error_status != 0 {
                            return Err(Failure::Refused { status: reply.pdu.error_status, index: reply.pdu.error_index });
                        }
                        return Ok(reply.pdu.bindings);
                    }
                    Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => break,
                    Err(e) => return Err(io_failure(&e)),
                }
            }
        }
        Err(Failure::NoAnswer)
    }

    fn ask(&mut self, kind: Kind, oids: &[Oid]) -> Result<Vec<(Oid, Value)>, Failure> {
        self.exchange(kind, 0, 0, oids.iter().map(|o| (o.clone(), Value::Null)).collect())
    }

    /// Lit des variables. Les absentes valent `None` (en v1, une seule absente fait échouer tout le message : on les redemande une à une).
    pub fn get_many(&mut self, oids: &[Oid]) -> Result<Vec<(Oid, Option<Value>)>, Failure> {
        let mut out = Vec::new();
        for chunk in oids.chunks(PER_REQUEST) {
            match self.ask(Kind::Get, chunk) {
                Ok(bindings) => out.extend(bindings.into_iter().map(|(oid, value)| (oid, Some(value).filter(|v| !v.is_missing())))),
                Err(Failure::Refused { status: 2, .. }) if chunk.len() > 1 => {
                    for oid in chunk {
                        match self.ask(Kind::Get, std::slice::from_ref(oid)) {
                            Ok(bindings) => out.extend(bindings.into_iter().map(|(o, v)| (o, Some(v).filter(|v| !v.is_missing())))),
                            Err(Failure::Refused { status: 2, .. }) => out.push((oid.clone(), None)),
                            Err(other) => return Err(other),
                        }
                    }
                }
                Err(Failure::Refused { status: 2, .. }) => out.push((chunk[0].clone(), None)),
                Err(other) => return Err(other),
            }
        }
        Ok(out)
    }

    /// Lit une variable ; `Ok(None)` si elle n'existe pas.
    pub fn get_one(&mut self, oid: &Oid) -> Result<Option<Value>, Failure> {
        Ok(self.get_many(std::slice::from_ref(oid))?.into_iter().next().and_then(|(_, v)| v))
    }

    fn page(&mut self, after: &Oid, bulk: i64) -> Result<Vec<(Oid, Value)>, Failure> {
        match self.version {
            Version::V2c => self.exchange(Kind::GetBulk, 0, bulk, vec![(after.clone(), Value::Null)]),
            Version::V1 => self.ask(Kind::GetNext, std::slice::from_ref(after)),
        }
    }

    /// Lit toute la branche sous `root` (au plus `limit` lignes), comme `snmpwalk`.
    pub fn walk(&mut self, root: &Oid, limit: usize) -> Result<Walk, Failure> {
        let mut rows: Vec<(Oid, Value)> = Vec::new();
        let mut last = root.clone();
        let mut bulk = BULK;
        'pages: loop {
            let page = match self.page(&last, bulk) {
                Ok(page) => page,
                // L'agent ne tient pas la réponse dans un datagramme : on redemande moins de lignes à la fois.
                Err(Failure::Refused { status: 1, .. }) if bulk > 1 => {
                    bulk = (bulk / 4).max(1);
                    continue;
                }
                // v1 : « noSuchName » = fin de la MIB.
                Err(Failure::Refused { status: 2, .. }) if self.version == Version::V1 => break,
                Err(other) => return Err(other),
            };
            if page.is_empty() {
                break;
            }
            for (oid, value) in page {
                if value == Value::EndOfMibView || !oid.starts_with(root) || oid <= last {
                    break 'pages;
                }
                if rows.len() >= limit {
                    return Ok(Walk { rows, truncated: true });
                }
                last = oid.clone();
                rows.push((oid, value));
            }
        }
        if rows.is_empty() {
            // `root` est une variable et non une branche : on la lit directement.
            if let Some(value) = self.get_one(root).ok().flatten() {
                rows.push((root.clone(), value));
            }
        }
        Ok(Walk { rows, truncated: false })
    }
}

#[cfg(test)]
pub(crate) mod testing {
    //! Faux agent SNMP : répond à GET, GETNEXT et GETBULK depuis une table d'objets, comme `snmpd`.

    use std::collections::BTreeMap;
    use std::net::{SocketAddr, UdpSocket};
    use std::ops::Bound;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::thread;

    use super::super::ber::{Kind, Message, Oid, Pdu, Value};

    #[derive(Clone)]
    pub struct Agent {
        pub community: String,
        pub store: BTreeMap<Oid, Value>,
        /// Ignore les N premières questions (pour tester les nouvelles tentatives).
        pub ignore_first: usize,
        /// Répond « tooBig » au-delà de ce nombre de variables par réponse.
        pub too_big_above: Option<usize>,
        /// Envoie d'abord un paquet illisible puis une réponse d'un autre identifiant.
        pub noisy: bool,
    }

    impl Agent {
        pub fn new(community: &str) -> Agent {
            Agent { community: community.into(), store: BTreeMap::new(), ignore_first: 0, too_big_above: None, noisy: false }
        }

        pub fn with(mut self, oid: &str, value: Value) -> Agent {
            self.store.insert(Oid::parse(oid).unwrap(), value);
            self
        }

        pub fn text(self, oid: &str, text: &str) -> Agent {
            self.with(oid, Value::Text(text.as_bytes().to_vec()))
        }

        fn after(&self, oid: &Oid) -> Option<(&Oid, &Value)> {
            self.store.range((Bound::Excluded(oid), Bound::Unbounded)).next()
        }

        fn answer(&self, message: &Message) -> Pdu {
            let v1 = message.version == 0;
            let pdu = &message.pdu;
            let mut out = Pdu { kind: Kind::Response, request_id: pdu.request_id, error_status: 0, error_index: 0, bindings: Vec::new() };
            match pdu.kind {
                Kind::Get => {
                    for (i, (oid, _)) in pdu.bindings.iter().enumerate() {
                        match self.store.get(oid) {
                            Some(v) => out.bindings.push((oid.clone(), v.clone())),
                            None if v1 => return Pdu { error_status: 2, error_index: i as i64 + 1, bindings: pdu.bindings.clone(), ..out },
                            None => out.bindings.push((oid.clone(), Value::NoSuchObject)),
                        }
                    }
                }
                Kind::GetNext => {
                    for (i, (oid, _)) in pdu.bindings.iter().enumerate() {
                        match self.after(oid) {
                            Some((k, v)) => out.bindings.push((k.clone(), v.clone())),
                            None if v1 => return Pdu { error_status: 2, error_index: i as i64 + 1, bindings: pdu.bindings.clone(), ..out },
                            None => out.bindings.push((oid.clone(), Value::EndOfMibView)),
                        }
                    }
                }
                Kind::GetBulk => {
                    let repetitions = usize::try_from(pdu.error_index).unwrap_or(0).min(100);
                    let mut cursor = pdu.bindings.first().map(|(o, _)| o.clone()).unwrap_or_else(|| Oid(vec![1, 3]));
                    for _ in 0..repetitions {
                        match self.after(&cursor) {
                            Some((k, v)) => {
                                out.bindings.push((k.clone(), v.clone()));
                                cursor = k.clone();
                            }
                            None => {
                                out.bindings.push((cursor.clone(), Value::EndOfMibView));
                                break;
                            }
                        }
                    }
                }
                Kind::Response => {}
            }
            if self.too_big_above.is_some_and(|max| out.bindings.len() > max) {
                return Pdu { error_status: 1, bindings: pdu.bindings.clone(), ..out };
            }
            out
        }
    }

    /// Démarre le faux agent sur la boucle locale.
    pub fn serve(agent: Agent) -> SocketAddr {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = socket.local_addr().unwrap();
        let seen = Arc::new(AtomicUsize::new(0));
        thread::spawn(move || {
            let mut buffer = [0u8; 65_535];
            while let Ok((n, from)) = socket.recv_from(&mut buffer) {
                if seen.fetch_add(1, Ordering::SeqCst) < agent.ignore_first {
                    continue;
                }
                let Ok(message) = Message::decode(&buffer[..n]) else { continue };
                if message.community != agent.community.as_bytes() {
                    continue;
                }
                let answer = agent.answer(&message);
                if agent.noisy {
                    let _ = socket.send_to(&[0xff, 0x00, 0x13], from);
                    let stray = Message { pdu: Pdu { request_id: message.pdu.request_id.wrapping_add(1000), ..answer.clone() }, ..message.clone() };
                    let _ = socket.send_to(&stray.encode(), from);
                }
                let _ = socket.send_to(&Message { version: message.version, community: message.community.clone(), pdu: answer }.encode(), from);
            }
        });
        addr
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::testing::{serve, Agent};
    use super::*;

    fn oid(text: &str) -> Oid {
        Oid::parse(text).unwrap()
    }

    fn client(addr: SocketAddr, version: Version, community: &str) -> Client {
        Client::connect(addr, version, community, Duration::from_millis(400), 1).unwrap()
    }

    fn agent() -> Agent {
        let mut agent = Agent::new("public").text("1.3.6.1.2.1.1.1.0", "Switch de test").text("1.3.6.1.2.1.1.5.0", "sw-1").with("1.3.6.1.2.1.1.3.0", Value::TimeTicks(8_640_000));
        for i in 1..=45u32 {
            agent = agent.with(&format!("1.3.6.1.2.1.2.2.1.2.{i}"), Value::Text(format!("Gi0/{i}").into_bytes()));
        }
        agent.text("1.3.6.1.2.1.4.1.0", "après les interfaces")
    }

    #[test]
    fn get_returns_values_and_none_for_missing_objects() {
        for version in [Version::V2c, Version::V1] {
            let addr = serve(agent());
            let mut c = client(addr, version, "public");
            let rows = c.get_many(&[oid("1.3.6.1.2.1.1.1.0"), oid("1.3.6.1.2.1.1.99.0"), oid("1.3.6.1.2.1.1.5.0")]).unwrap();
            assert_eq!(rows.len(), 3, "{version:?}");
            assert_eq!(rows[0].1, Some(Value::Text(b"Switch de test".to_vec())));
            assert_eq!(rows[1].1, None, "{version:?} : une variable absente n'empêche pas de lire les autres");
            assert_eq!(rows[2].1, Some(Value::Text(b"sw-1".to_vec())));
            assert_eq!(c.get_one(&oid("1.3.6.1.2.1.1.3.0")).unwrap(), Some(Value::TimeTicks(8_640_000)));
            assert_eq!(c.get_one(&oid("1.3.6.1.2.1.77.0")).unwrap(), None);
        }
    }

    #[test]
    fn walk_reads_exactly_one_branch_with_getbulk_and_getnext() {
        for version in [Version::V2c, Version::V1] {
            let addr = serve(agent());
            let mut c = client(addr, version, "public");
            let walk = c.walk(&oid("1.3.6.1.2.1.2.2.1.2"), 1000).unwrap();
            assert_eq!(walk.rows.len(), 45, "{version:?}");
            assert!(!walk.truncated);
            assert_eq!(walk.rows[0].0, oid("1.3.6.1.2.1.2.2.1.2.1"));
            assert_eq!(walk.rows[44].1, Value::Text(b"Gi0/45".to_vec()));
            assert!(walk.rows.iter().all(|(o, _)| o.starts_with(&oid("1.3.6.1.2.1.2.2.1.2"))), "rien en dehors de la branche");
        }
    }

    #[test]
    fn walk_stops_at_the_limit_and_says_so() {
        let addr = serve(agent());
        let mut c = client(addr, Version::V2c, "public");
        let walk = c.walk(&oid("1.3.6.1.2.1.2.2.1.2"), 10).unwrap();
        assert_eq!(walk.rows.len(), 10);
        assert!(walk.truncated);
        let exact = c.walk(&oid("1.3.6.1.2.1.2.2.1.2"), 45).unwrap();
        assert_eq!((exact.rows.len(), exact.truncated), (45, false), "pile à la limite : rien de coupé");
    }

    #[test]
    fn walking_a_single_variable_or_an_empty_branch() {
        let addr = serve(agent());
        let mut c = client(addr, Version::V2c, "public");
        let leaf = c.walk(&oid("1.3.6.1.2.1.1.5.0"), 10).unwrap();
        assert_eq!(leaf.rows, vec![(oid("1.3.6.1.2.1.1.5.0"), Value::Text(b"sw-1".to_vec()))]);
        assert!(c.walk(&oid("1.3.6.1.2.1.99"), 10).unwrap().rows.is_empty());
        assert!(c.walk(&oid("1.3.6.1.9"), 10).unwrap().rows.is_empty(), "après la fin de la MIB");
    }

    #[test]
    fn a_wrong_community_or_a_silent_port_is_no_answer() {
        let addr = serve(agent());
        let mut wrong = client(addr, Version::V2c, "privee");
        assert_eq!(wrong.get_one(&oid("1.3.6.1.2.1.1.1.0")), Err(Failure::NoAnswer));
        assert!(Failure::NoAnswer.explain().contains("communauté"));
        // un port fermé : l'ICMP « port injoignable » revient et est expliqué
        let closed = {
            let s = UdpSocket::bind("127.0.0.1:0").unwrap();
            s.local_addr().unwrap()
        };
        let mut dead = client(closed, Version::V2c, "public");
        let err = dead.get_one(&oid("1.3.6.1.2.1.1.1.0")).unwrap_err();
        assert!(matches!(err, Failure::Other(ref t) if t.contains("port injoignable")) || err == Failure::NoAnswer, "{err:?}");
    }

    #[test]
    fn an_icmp_port_unreachable_is_explained_the_same_way_on_every_system() {
        // « Connexion refusée » (Linux, macOS) ou « réinitialisée » (Windows, code 10054) : même explication.
        for kind in [ErrorKind::ConnectionRefused, ErrorKind::ConnectionReset] {
            let failure = io_failure(&std::io::Error::from(kind));
            assert!(matches!(failure, Failure::Other(ref t) if t.contains("port injoignable")), "{failure:?}");
        }
        let other = io_failure(&std::io::Error::from(ErrorKind::PermissionDenied));
        assert!(matches!(other, Failure::Other(ref t) if t.starts_with("erreur réseau")), "{other:?}");
    }

    #[test]
    fn lost_requests_are_retried_and_stray_packets_ignored() {
        let mut slow = agent();
        slow.ignore_first = 1;
        let mut c = client(serve(slow), Version::V2c, "public");
        assert!(c.get_one(&oid("1.3.6.1.2.1.1.1.0")).unwrap().is_some(), "la 2e tentative aboutit");
        let mut noisy = agent();
        noisy.noisy = true;
        let mut c = client(serve(noisy), Version::V2c, "public");
        assert_eq!(c.get_one(&oid("1.3.6.1.2.1.1.5.0")).unwrap(), Some(Value::Text(b"sw-1".to_vec())), "paquet illisible et mauvais identifiant ignorés");
    }

    #[test]
    fn too_big_replies_make_the_walk_ask_for_fewer_rows() {
        let mut picky = agent();
        picky.too_big_above = Some(4);
        let mut c = client(serve(picky), Version::V2c, "public");
        let walk = c.walk(&oid("1.3.6.1.2.1.2.2.1.2"), 1000).unwrap();
        assert_eq!(walk.rows.len(), 45);
    }

    #[test]
    fn agent_errors_are_explained() {
        assert!(Failure::Refused { status: 6, index: 0 }.explain().contains("accès refusé"));
        assert!(Failure::Refused { status: 16, index: 0 }.explain().contains("accès refusé"));
        assert!(Failure::Refused { status: 99, index: 0 }.explain().contains("99"));
        assert!(Failure::Refused { status: 5, index: 0 }.explain().contains("genErr"));
    }
}
