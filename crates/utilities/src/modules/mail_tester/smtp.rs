//! Dialogue SMTP de contrôle : bannière, `EHLO`, `STARTTLS` (ou TLS direct) puis `QUIT`.
//!
//! **Aucun message n'est jamais envoyé** : la session s'arrête avant `MAIL FROM`. On ne teste donc ni le relais ouvert ni
//! l'existence d'une boîte, ce qui serait intrusif.

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use multitool_core::i18n::tr;
use multitool_core::tf;
use rustls::pki_types::ServerName;
use rustls::{ClientConnection, RootCertStore, StreamOwned};

use crate::modules::tls_cert::{self, Found};

/// Nom annoncé dans `EHLO` : le domaine réservé `.invalid` ne désigne jamais une vraie machine.
pub const HELO_NAME: &str = "multitool.invalid";

/// Plafonds contre un serveur qui répondrait n'importe quoi.
const MAX_REPLY_LINES: usize = 64;
const MAX_REPLY_BYTES: usize = 16 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Connexion en clair, puis `STARTTLS` s'il est proposé (ports 25 et 587).
    Starttls,
    /// TLS dès la connexion (port 465).
    Implicit,
}

/// Réponse SMTP : code et texte de chaque ligne (sans le code).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reply {
    pub code: u16,
    pub lines: Vec<String>,
}

impl Reply {
    pub fn text(&self) -> String {
        self.lines.join(" ")
    }
}

/// Réponse à `EHLO` : nom du serveur et extensions annoncées (une par ligne, en majuscules).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ehlo {
    pub greeting: String,
    pub extensions: Vec<String>,
}

impl Ehlo {
    fn from_reply(reply: &Reply) -> Self {
        let mut lines = reply.lines.iter();
        let greeting = lines.next().cloned().unwrap_or_default();
        Self { greeting, extensions: lines.map(|l| l.trim().to_ascii_uppercase()).collect() }
    }

    /// Paramètres d'une extension (`AUTH PLAIN LOGIN` donne `["PLAIN", "LOGIN"]`) ; `None` si elle n'est pas annoncée.
    pub fn extension(&self, name: &str) -> Option<Vec<&str>> {
        self.extensions.iter().find_map(|line| {
            let mut words = line.split_whitespace();
            let head = words.next()?;
            // Anciennes versions : « AUTH=LOGIN PLAIN » (le premier paramètre est collé au nom).
            let (keyword, first) = head.split_once('=').map_or((head, None), |(k, v)| (k, Some(v)));
            (keyword == name).then(|| first.into_iter().chain(words).collect())
        })
    }
}

/// Ce qu'est devenu le passage en TLS.
#[derive(Clone, Debug)]
pub enum Tls {
    Done(Found),
    /// Le serveur a répondu autre chose que 220 à `STARTTLS`.
    Refused(String),
    /// La poignée de main TLS a échoué.
    Failed(String),
}

/// Tout ce que le dialogue a appris d'un serveur.
#[derive(Clone, Debug)]
pub struct Probe {
    pub address: SocketAddr,
    pub connect: Duration,
    pub banner: Option<Reply>,
    /// Temps écoulé entre la connexion TCP (et TLS en mode direct) et la bannière.
    pub banner_after: Duration,
    /// `EHLO` avant le chiffrement (mode `Starttls`).
    pub ehlo: Option<Ehlo>,
    pub tls: Option<Tls>,
    /// `EHLO` une fois la connexion chiffrée.
    pub ehlo_tls: Option<Ehlo>,
    /// Pourquoi le dialogue s'est arrêté avant la fin, s'il s'est arrêté.
    pub stopped: Option<String>,
}

/// Flux clair ou chiffré, lisible et inscriptible de la même façon.
enum Link {
    Plain(TcpStream),
    Tls(Box<StreamOwned<ClientConnection, TcpStream>>),
}

impl Read for Link {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Link::Plain(s) => s.read(buf),
            Link::Tls(s) => s.read(buf),
        }
    }
}

impl Write for Link {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Link::Plain(s) => s.write(buf),
            Link::Tls(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Link::Plain(s) => s.flush(),
            Link::Tls(s) => s.flush(),
        }
    }
}

struct Dialog {
    link: Link,
    pending: Vec<u8>,
}

impl Dialog {
    fn new(link: Link) -> Self {
        Self { link, pending: Vec::new() }
    }

    fn send(&mut self, line: &str) -> Result<(), String> {
        self.link.write_all(format!("{line}\r\n").as_bytes()).and_then(|()| self.link.flush()).map_err(describe_io)
    }

    /// Lit une réponse complète (les lignes `250-…` continuent jusqu'à la ligne `250 …`).
    fn reply(&mut self) -> Result<Reply, String> {
        let mut code = 0;
        let mut lines = Vec::new();
        loop {
            let line = self.line()?;
            let bytes = line.as_bytes();
            if bytes.len() < 3 || !bytes[..3].iter().all(u8::is_ascii_digit) || !matches!(bytes.get(3), None | Some(b' ') | Some(b'-')) {
                return Err(tr("réponse qui n'est pas du SMTP (ce port ne parle peut-être pas SMTP)", "reply that is not SMTP (this port may not speak SMTP)").into());
            }
            let this: u16 = line[..3].parse().unwrap_or(0);
            if !lines.is_empty() && this != code {
                return Err(tr("réponse SMTP incohérente (codes différents sur une même réponse)", "inconsistent SMTP reply (different codes within a single reply)").into());
            }
            code = this;
            lines.push(line.get(4..).unwrap_or("").trim().to_string());
            if bytes.get(3) != Some(&b'-') {
                return Ok(Reply { code, lines });
            }
            if lines.len() >= MAX_REPLY_LINES {
                return Err(tr("réponse SMTP interminable", "endless SMTP reply").into());
            }
        }
    }

    fn line(&mut self) -> Result<String, String> {
        loop {
            if let Some(end) = self.pending.iter().position(|b| *b == b'\n') {
                let raw: Vec<u8> = self.pending.drain(..=end).collect();
                return Ok(String::from_utf8_lossy(&raw).trim_end_matches(['\r', '\n']).to_string());
            }
            if self.pending.len() > MAX_REPLY_BYTES {
                return Err(tr("ligne de réponse trop longue", "reply line too long").into());
            }
            let mut chunk = [0u8; 2048];
            match self.link.read(&mut chunk) {
                Ok(0) => return Err(tr("connexion fermée par le serveur", "connection closed by the server").into()),
                Ok(n) => self.pending.extend_from_slice(&chunk[..n]),
                Err(e) => return Err(describe_io(e)),
            }
        }
    }
}

fn describe_io(error: io::Error) -> String {
    match error.kind() {
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => tr("pas de réponse (délai dépassé)", "no reply (timed out)").into(),
        io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted | io::ErrorKind::BrokenPipe | io::ErrorKind::UnexpectedEof => tr("connexion coupée par le serveur", "connection cut by the server").into(),
        _ => error.to_string(),
    }
}

/// Connexion TCP à la première adresse qui répond ; l'erreur est la dernière rencontrée, en français.
fn connect(addrs: &[SocketAddr], timeout: Duration) -> Result<(TcpStream, SocketAddr, Duration), String> {
    let mut last = None;
    for addr in addrs {
        let start = Instant::now();
        match TcpStream::connect_timeout(addr, timeout) {
            Ok(stream) => {
                stream.set_read_timeout(Some(timeout)).ok();
                stream.set_write_timeout(Some(timeout)).ok();
                return Ok((stream, *addr, start.elapsed()));
            }
            Err(e) => last = Some(e),
        }
    }
    Err(match last {
        None => tr("aucune adresse à contacter", "no address to contact").to_string(),
        Some(e) => match e.kind() {
            io::ErrorKind::TimedOut => tr("le serveur ne répond pas (délai dépassé) : le port est peut-être filtré, ou bloqué par votre fournisseur d'accès (le port 25 l'est très souvent)", "the server is not responding (timed out): the port may be filtered, or blocked by your internet provider (port 25 very often is)").into(),
            io::ErrorKind::ConnectionRefused => tr("connexion refusée : aucun service n'écoute sur ce port", "connection refused: no service is listening on this port").into(),
            _ => tf!("connexion impossible : {e}", "connection impossible: {e}"),
        },
    })
}

/// Poignée de main TLS sur une connexion TCP déjà ouverte.
fn start_tls(mut tcp: TcpStream, host: &str, roots: RootCertStore) -> Result<(Link, Found), String> {
    let (config, verdict) = tls_cert::recording_config(roots)?;
    let name = ServerName::try_from(host.to_string()).map_err(|_| tr("nom de serveur invalide pour TLS", "invalid server name for TLS").to_string())?;
    let mut conn = ClientConnection::new(config, name).map_err(|e| e.to_string())?;
    while conn.is_handshaking() {
        conn.complete_io(&mut tcp).map_err(|e| tf!("échange TLS impossible : {}", "TLS exchange impossible: {}", describe_io(e)))?;
    }
    let found = tls_cert::found_after_handshake(&conn, &verdict)?;
    Ok((Link::Tls(Box::new(StreamOwned::new(conn, tcp))), found))
}

fn greet(dialog: &mut Dialog) -> Result<Ehlo, String> {
    dialog.send(&format!("EHLO {HELO_NAME}"))?;
    let reply = dialog.reply()?;
    if reply.code != 250 {
        return Err(tf!("EHLO refusé : {} {}", "EHLO refused: {} {}", reply.code, reply.text()));
    }
    Ok(Ehlo::from_reply(&reply))
}

/// Interroge un serveur de messagerie. `host` sert de nom à vérifier dans le certificat (SNI). Renvoie une erreur
/// seulement si la connexion elle-même est impossible ; un dialogue interrompu se lit dans `Probe::stopped`.
pub fn probe(addrs: &[SocketAddr], host: &str, mode: Mode, roots: RootCertStore, timeout: Duration) -> Result<Probe, String> {
    let (tcp, address, connect_time) = connect(addrs, timeout)?;
    let mut probe = Probe { address, connect: connect_time, banner: None, banner_after: Duration::ZERO, ehlo: None, tls: None, ehlo_tls: None, stopped: None };
    let started = Instant::now();

    let mut dialog = match mode {
        Mode::Starttls => Dialog::new(Link::Plain(tcp)),
        Mode::Implicit => match start_tls(tcp, host, roots.clone()) {
            Ok((link, found)) => {
                probe.tls = Some(Tls::Done(found));
                Dialog::new(link)
            }
            Err(e) => {
                probe.tls = Some(Tls::Failed(e));
                return Ok(probe);
            }
        },
    };

    match dialog.reply() {
        Ok(banner) => {
            probe.banner_after = started.elapsed();
            let ready = banner.code == 220;
            let text = format!("{} {}", banner.code, banner.text());
            probe.banner = Some(banner);
            if !ready {
                probe.stopped = Some(tf!("le serveur refuse la session : {text}", "the server refuses the session: {text}"));
                return Ok(probe);
            }
        }
        Err(e) => {
            probe.stopped = Some(tf!("pas de bannière : {e}", "no banner: {e}"));
            return Ok(probe);
        }
    }

    let first = match greet(&mut dialog) {
        Ok(ehlo) => ehlo,
        Err(e) => {
            probe.stopped = Some(e);
            return Ok(probe);
        }
    };
    if mode == Mode::Implicit {
        probe.ehlo_tls = Some(first);
        let _ = dialog.send("QUIT");
        return Ok(probe);
    }
    let offers_starttls = first.extension("STARTTLS").is_some();
    probe.ehlo = Some(first);
    if !offers_starttls {
        let _ = dialog.send("QUIT");
        return Ok(probe);
    }

    // STARTTLS : le serveur répond 220, puis la poignée de main TLS commence sur la même connexion.
    let tcp = match dialog.send("STARTTLS").and_then(|()| dialog.reply()) {
        Ok(reply) if reply.code == 220 => match dialog.link {
            Link::Plain(tcp) => tcp,
            Link::Tls(_) => unreachable!("STARTTLS n'est envoyé qu'en clair"),
        },
        Ok(reply) => {
            probe.tls = Some(Tls::Refused(format!("{} {}", reply.code, reply.text())));
            let _ = dialog.send("QUIT");
            return Ok(probe);
        }
        Err(e) => {
            probe.tls = Some(Tls::Refused(e));
            return Ok(probe);
        }
    };
    match start_tls(tcp, host, roots) {
        Ok((link, found)) => {
            probe.tls = Some(Tls::Done(found));
            let mut secure = Dialog::new(link);
            match greet(&mut secure) {
                Ok(ehlo) => probe.ehlo_tls = Some(ehlo),
                Err(e) => probe.stopped = Some(tf!("après STARTTLS : {e}", "after STARTTLS: {e}")),
            }
            let _ = secure.send("QUIT");
        }
        Err(e) => probe.tls = Some(Tls::Failed(e)),
    }
    Ok(probe)
}

#[cfg(test)]
pub(crate) mod testing {
    //! Faux serveur SMTP pour les essais : bannière, extensions et certificat au choix.

    use std::io::{BufRead, BufReader, Write};
    use std::net::{SocketAddr, TcpListener};
    use std::sync::Arc;
    use std::thread;

    use rcgen::{CertificateParams, DnType, KeyPair};
    use rustls::pki_types::CertificateDer;

    pub struct Fake {
        /// Première ligne envoyée (`220 mx.exemple.fr ESMTP`) ; vide pour ne rien envoyer.
        pub banner: String,
        /// Lignes d'extensions de la réponse à EHLO avant TLS.
        pub plain_extensions: Vec<String>,
        /// Lignes d'extensions après TLS.
        pub tls_extensions: Vec<String>,
        /// Réponse à STARTTLS (`220 Go ahead`, `454 TLS not available`) ; `None` : le serveur fait TLS pour de bon.
        pub starttls_reply: String,
        /// Certificat servi : (noms, année d'expiration). `None` : pas de TLS du tout.
        pub cert: Option<(Vec<String>, i32)>,
        /// TLS direct (port 465) au lieu de STARTTLS.
        pub implicit: bool,
    }

    impl Fake {
        pub fn starttls(host: &str) -> Self {
            Self {
                banner: format!("220 {host} ESMTP ready"),
                plain_extensions: vec!["PIPELINING".into(), "SIZE 35882577".into(), "STARTTLS".into(), "8BITMIME".into()],
                tls_extensions: vec!["PIPELINING".into(), "SIZE 35882577".into(), "AUTH PLAIN LOGIN".into(), "8BITMIME".into(), "SMTPUTF8".into()],
                starttls_reply: "220 2.0.0 Ready to start TLS".into(),
                cert: Some((vec![host.to_string()], 2090)),
                implicit: false,
            }
        }
    }

    pub fn certificate(names: &[String], not_after_year: i32) -> (Vec<u8>, Vec<u8>) {
        let mut params = CertificateParams::new(names.to_vec()).unwrap();
        params.distinguished_name.push(DnType::CommonName, names[0].clone());
        params.not_before = rcgen::date_time_ymd(2020, 1, 1);
        params.not_after = rcgen::date_time_ymd(not_after_year, 1, 1);
        let key = KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();
        (cert.der().to_vec(), key.serialize_der())
    }

    fn reply_lines(code: u16, first: &str, extensions: &[String]) -> String {
        let mut out = String::new();
        let mut all = vec![first.to_string()];
        all.extend(extensions.iter().cloned());
        for (i, line) in all.iter().enumerate() {
            let sep = if i + 1 < all.len() { '-' } else { ' ' };
            out.push_str(&format!("{code}{sep}{line}\r\n"));
        }
        out
    }

    /// Joue le dialogue sur n'importe quel flux (clair ou chiffré). Renvoie `true` si le client demande STARTTLS et que la réponse est 220.
    fn talk<S: std::io::Read + std::io::Write>(stream: &mut S, fake: &Fake, extensions: &[String], first_session: bool) -> bool {
        let mut reader = BufReader::new(stream);
        loop {
            let mut line = String::new();
            if reader.read_line(&mut line).unwrap_or(0) == 0 {
                return false;
            }
            let upper = line.trim().to_ascii_uppercase();
            let out = if upper.starts_with("EHLO") {
                reply_lines(250, "mx.test greets multitool", extensions)
            } else if upper == "STARTTLS" && first_session {
                let reply = format!("{}\r\n", fake.starttls_reply);
                reader.get_mut().write_all(reply.as_bytes()).unwrap();
                return fake.starttls_reply.starts_with("220");
            } else if upper == "QUIT" {
                reader.get_mut().write_all(b"221 bye\r\n").ok();
                return false;
            } else {
                "502 not implemented\r\n".to_string()
            };
            reader.get_mut().write_all(out.as_bytes()).unwrap();
        }
    }

    /// Lance le faux serveur ; renvoie son adresse. Il sert les connexions l'une après l'autre.
    pub fn serve(fake: Fake) -> SocketAddr {
        let config = fake.cert.as_ref().map(|(names, year)| {
            let (cert, key) = certificate(names, *year);
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            Arc::new(
                rustls::ServerConfig::builder_with_provider(provider)
                    .with_safe_default_protocol_versions()
                    .unwrap()
                    .with_no_client_auth()
                    .with_single_cert(vec![CertificateDer::from(cert)], rustls::pki_types::PrivateKeyDer::try_from(key).unwrap())
                    .unwrap(),
            )
        });
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        thread::spawn(move || {
            while let Ok((mut tcp, _)) = listener.accept() {
                tcp.set_read_timeout(Some(std::time::Duration::from_secs(5))).ok();
                if fake.implicit {
                    let Some(config) = &config else { continue };
                    let mut conn = rustls::ServerConnection::new(config.clone()).unwrap();
                    while conn.is_handshaking() {
                        if conn.complete_io(&mut tcp).is_err() {
                            break;
                        }
                    }
                    let mut tls = rustls::Stream::new(&mut conn, &mut tcp);
                    if !fake.banner.is_empty() {
                        let _ = tls.write_all(format!("{}\r\n", fake.banner).as_bytes());
                    }
                    talk(&mut tls, &fake, &fake.tls_extensions, false);
                    continue;
                }
                if !fake.banner.is_empty() {
                    let _ = tcp.write_all(format!("{}\r\n", fake.banner).as_bytes());
                }
                if !talk(&mut tcp, &fake, &fake.plain_extensions, true) {
                    continue;
                }
                let Some(config) = &config else { continue };
                let mut conn = rustls::ServerConnection::new(config.clone()).unwrap();
                while conn.is_handshaking() {
                    if conn.complete_io(&mut tcp).is_err() {
                        break;
                    }
                }
                let mut tls = rustls::Stream::new(&mut conn, &mut tcp);
                talk(&mut tls, &fake, &fake.tls_extensions, false);
            }
        });
        addr
    }
}

#[cfg(test)]
mod tests {
    use super::testing::{serve, Fake};
    use super::*;

    const WAIT: Duration = Duration::from_secs(5);

    /// Racines de confiance habituelles : le certificat auto-signé du faux serveur doit y être refusé.
    fn trust_nothing() -> RootCertStore {
        tls_cert::builtin_roots()
    }

    #[test]
    fn replies_are_parsed_with_continuation_lines() {
        let addr = serve(Fake { cert: None, ..Fake::starttls("mx.test") });
        let tcp = TcpStream::connect(addr).unwrap();
        tcp.set_read_timeout(Some(WAIT)).ok();
        let mut dialog = Dialog::new(Link::Plain(tcp));
        assert_eq!(dialog.reply().unwrap(), Reply { code: 220, lines: vec!["mx.test ESMTP ready".into()] });
        dialog.send("EHLO x").unwrap();
        let reply = dialog.reply().unwrap();
        assert_eq!(reply.code, 250);
        assert_eq!(reply.lines.len(), 5, "{reply:?}");
        let ehlo = Ehlo::from_reply(&reply);
        assert_eq!(ehlo.greeting, "mx.test greets multitool");
        assert_eq!(ehlo.extension("SIZE"), Some(vec!["35882577"]));
        assert_eq!(ehlo.extension("STARTTLS"), Some(vec![]));
        assert_eq!(ehlo.extension("AUTH"), None);
    }

    #[test]
    fn extensions_are_read_case_insensitively_and_in_the_old_auth_form() {
        let reply = Reply { code: 250, lines: vec!["mx".into(), "auth=login plain".into(), "StartTLS".into()] };
        let ehlo = Ehlo::from_reply(&reply);
        assert_eq!(ehlo.extension("AUTH"), Some(vec!["LOGIN", "PLAIN"]));
        assert!(ehlo.extension("STARTTLS").is_some());
    }

    #[test]
    fn a_full_starttls_dialog_reads_both_sides_of_the_encryption() {
        let addr = serve(Fake::starttls("mx.test"));
        let probe = probe(&[addr], "mx.test", Mode::Starttls, trust_nothing(), WAIT).unwrap();
        assert_eq!(probe.stopped, None, "{probe:?}");
        assert_eq!(probe.banner.as_ref().unwrap().code, 220);
        let before = probe.ehlo.as_ref().unwrap();
        assert!(before.extension("STARTTLS").is_some() && before.extension("AUTH").is_none());
        let Some(Tls::Done(found)) = &probe.tls else { panic!("{:?}", probe.tls) };
        assert!(found.version.starts_with("TLS 1."), "{}", found.version);
        assert!(found.trust_error.is_some(), "aucune racine de confiance : le certificat doit être refusé");
        let after = probe.ehlo_tls.as_ref().unwrap();
        assert_eq!(after.extension("AUTH"), Some(vec!["PLAIN", "LOGIN"]), "AUTH n'est annoncé qu'après le chiffrement");
    }

    #[test]
    fn a_server_without_starttls_is_reported_as_plain() {
        let mut fake = Fake::starttls("mx.test");
        fake.plain_extensions = vec!["PIPELINING".into(), "SIZE 1000".into()];
        let addr = serve(fake);
        let probe = probe(&[addr], "mx.test", Mode::Starttls, trust_nothing(), WAIT).unwrap();
        assert!(probe.tls.is_none() && probe.ehlo_tls.is_none(), "{probe:?}");
        assert_eq!(probe.ehlo.as_ref().unwrap().extension("SIZE"), Some(vec!["1000"]));
    }

    #[test]
    fn a_refused_starttls_is_reported_with_the_servers_words() {
        let mut fake = Fake::starttls("mx.test");
        fake.starttls_reply = "454 4.7.0 TLS not available due to local problem".into();
        let probe = probe(&[serve(fake)], "mx.test", Mode::Starttls, trust_nothing(), WAIT).unwrap();
        let Some(Tls::Refused(why)) = &probe.tls else { panic!("{:?}", probe.tls) };
        assert!(why.starts_with("454") && why.contains("not available"), "{why}");
    }

    #[test]
    fn implicit_tls_is_read_from_the_first_byte() {
        let mut fake = Fake::starttls("smtp.test");
        fake.implicit = true;
        let probe = probe(&[serve(fake)], "smtp.test", Mode::Implicit, trust_nothing(), WAIT).unwrap();
        assert!(matches!(probe.tls, Some(Tls::Done(_))), "{:?}", probe.tls);
        assert_eq!(probe.banner.as_ref().unwrap().code, 220);
        assert!(probe.ehlo.is_none());
        assert!(probe.ehlo_tls.as_ref().unwrap().extension("AUTH").is_some());
    }

    #[test]
    fn implicit_tls_against_a_plain_port_fails_with_a_clear_reason() {
        let addr = serve(Fake { cert: None, ..Fake::starttls("mx.test") });
        let probe = probe(&[addr], "mx.test", Mode::Implicit, trust_nothing(), WAIT).unwrap();
        assert!(matches!(probe.tls, Some(Tls::Failed(_))), "{:?}", probe.tls);
        assert!(probe.banner.is_none());
    }

    #[test]
    fn a_refusing_banner_stops_the_dialog() {
        let mut fake = Fake::starttls("mx.test");
        fake.banner = "554 5.3.2 no SMTP service here".into();
        let probe = probe(&[serve(fake)], "mx.test", Mode::Starttls, trust_nothing(), WAIT).unwrap();
        assert_eq!(probe.banner.as_ref().unwrap().code, 554);
        assert!(probe.stopped.as_ref().unwrap().contains("refuse la session"), "{:?}", probe.stopped);
        assert!(probe.ehlo.is_none());
    }

    #[test]
    fn a_non_smtp_service_is_recognised() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            while let Ok((mut s, _)) = listener.accept() {
                let _ = s.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n");
            }
        });
        let probe = probe(&[addr], "x.test", Mode::Starttls, trust_nothing(), WAIT).unwrap();
        assert!(probe.stopped.as_ref().unwrap().contains("pas du SMTP"), "{:?}", probe.stopped);
    }

    #[test]
    fn a_silent_server_times_out_and_a_closed_port_is_explained() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            let _held: Vec<_> = listener.incoming().flatten().collect();
            std::thread::sleep(Duration::from_secs(3));
        });
        let probe = probe(&[addr], "x.test", Mode::Starttls, trust_nothing(), Duration::from_millis(300)).unwrap();
        assert!(probe.stopped.as_ref().unwrap().contains("délai dépassé"), "{:?}", probe.stopped);
        let free = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap()
        };
        let error = super::probe(&[free], "x.test", Mode::Starttls, trust_nothing(), WAIT).unwrap_err();
        assert!(error.contains("refusée"), "{error}");
        assert!(super::probe(&[], "x.test", Mode::Starttls, trust_nothing(), WAIT).is_err());
    }

    #[test]
    fn oversized_replies_are_cut_short() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            while let Ok((mut s, _)) = listener.accept() {
                let mut text = String::new();
                for _ in 0..200 {
                    text.push_str("220-encore\r\n");
                }
                let _ = s.write_all(text.as_bytes());
            }
        });
        let probe = probe(&[addr], "x.test", Mode::Starttls, trust_nothing(), WAIT).unwrap();
        assert!(probe.stopped.as_ref().unwrap().contains("interminable"), "{:?}", probe.stopped);
    }
}
