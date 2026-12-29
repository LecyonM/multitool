//! « Certificat TLS d'un serveur » : se connecte à `hote:port`, lit la chaîne de certificats présentée par le serveur et dit en
//! français si elle est de confiance, quand elle expire, pour quels noms elle est valable et par qui elle a été émise.
//! Le certificat est lu même quand il est invalide (expiré, auto-signé…) : c'est justement ce qu'on veut diagnostiquer.

mod probe;

use std::io::Write;
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use multitool_core::i18n::tr;
use multitool_core::tf;
use multitool_core::{Field, Grid, Input, Output, Utility, UtilityError, UtilityInfo};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, RootCertStore, SignatureScheme};
use serde_json::json;
use sha2::{Digest, Sha256};
use x509_parser::prelude::*;

pub fn register(registry: &mut multitool_core::Registry) {
    registry.register(Box::new(TlsCert));
}

pub struct TlsCert;

impl Utility for TlsCert {
    fn info(&self) -> UtilityInfo {
        UtilityInfo::new(
            "tls_cert",
            tr("Certificat TLS d'un serveur", "TLS certificate of a server"),
            tr("Lit le certificat HTTPS (ou autre service TLS) d'un serveur : validité, expiration, noms couverts, émetteur et chaîne complète.", "Reads the HTTPS (or other TLS) certificate of a server: validity, expiry, covered names, issuer and full chain."),
            "Sécurité",
        ).watchable().order(30)
    }

    fn fields(&self) -> Vec<Field> {
        vec![
            Field::text("host", tr("Serveur", "Server")).default_value(json!("www.wikipedia.org")).placeholder(tr("exemple.com, exemple.com:8443 ou https://exemple.com", "example.com, example.com:8443 or https://example.com")),
            Field::textarea("more", tr("Surveiller plusieurs serveurs (un par ligne, ajoutés au serveur ci-dessus)", "Watch several servers (one per line, added to the server above)"))
                .placeholder(tr("exemple.com\nmail.exemple.com:993", "example.com\nmail.example.com:993"))
                .optional().advanced(),
            Field::number("port", "Port").default_value(json!(443)).range(1.0, 65535.0).optional().advanced(),
            Field::checkbox("probe", tr("Tester aussi les versions de TLS et les suites de chiffrement acceptées (une soixantaine de connexions courtes, quelques secondes ; un seul serveur)", "Also test the accepted TLS versions and cipher suites (about sixty short connections, a few seconds; a single server)")),
        ]
    }

    fn run(&self, input: &Input) -> Result<Output, UtilityError> {
        let (host, port) = parse_target(&input.string("host"), input.number("port").map(|n| n as u16)).map_err(UtilityError::InvalidInput)?;
        let more = input.string("more");
        let probe = input.bool("probe");
        if probe && !more.trim().is_empty() {
            return Err(UtilityError::InvalidInput(
                tr("Le test des versions et des suites ne se fait que pour un seul serveur : décochez la case ou videz la liste des autres serveurs.", "The versions and suites test only works for a single server: untick the box or empty the list of other servers.").into(),
            ));
        }
        if !more.trim().is_empty() {
            let mut targets = vec![(host, port)];
            for line in more.lines().map(str::trim).filter(|l| !l.is_empty()) {
                targets.push(parse_target(line, None).map_err(|e| UtilityError::InvalidInput(tf!("« {line} » : {e}", "“{line}”: {e}")))?);
            }
            if targets.len() > 40 {
                return Err(UtilityError::InvalidInput(tr("40 serveurs au plus à la fois.", "40 servers at most at a time.").into()));
            }
            let results: Vec<Result<Found, String>> = std::thread::scope(|s| {
                let handles: Vec<_> = targets.iter().map(|(h, p)| s.spawn(move || inspect(h, *p, Duration::from_secs(8)))).collect();
                handles.into_iter().map(|h| h.join().unwrap_or(Err(tr("erreur interne", "internal error").into()))).collect()
            });
            return Ok(render_watch(&targets, &results, now_secs()));
        }
        let found = inspect(&host, port, Duration::from_secs(8)).map_err(UtilityError::Failed)?;
        let mut output = render(&host, port, &found, now_secs());
        if probe {
            let report = probe::scan(&host, port, Duration::from_secs(5)).map_err(UtilityError::Failed)?;
            let (rows, text) = report.describe();
            output.table.extend(rows.into_iter().map(|(label, value)| multitool_core::Entry { label, value }));
            output.text = if output.text.is_empty() { text } else { format!("{}\n\n{text}", output.text) };
        }
        Ok(output)
    }
}

/// Accepte `hote`, `hote:port`, `https://hote[:port]/chemin`, `[::1]:443`. Le port du champ sert si l'adresse n'en donne pas.
pub fn parse_target(text: &str, port_field: Option<u16>) -> Result<(String, u16), String> {
    let mut t = text.trim();
    if t.is_empty() {
        return Err(tr("Saisissez un nom de serveur, par exemple exemple.com.", "Enter a server name, for example example.com.").into());
    }
    if let Some((_, rest)) = t.split_once("://") {
        t = rest;
    }
    t = t.split(['/', '?', '#']).next().unwrap_or(t);
    let default = port_field.unwrap_or(443);
    let (host, port) = if let Some(rest) = t.strip_prefix('[') {
        let (h, after) = rest.split_once(']').ok_or(tr("Adresse IPv6 incomplète : il manque « ] ».", "Incomplete IPv6 address: the “]” is missing."))?;
        let p = after.strip_prefix(':').map(|p| p.parse::<u16>().map_err(|_| tr("Port invalide.", "Invalid port.").to_string())).transpose()?;
        (h.to_string(), p.unwrap_or(default))
    } else if t.matches(':').count() == 1 {
        let (h, p) = t.split_once(':').unwrap();
        (h.to_string(), p.parse::<u16>().map_err(|_| tr("Port invalide.", "Invalid port.").to_string())?)
    } else {
        (t.to_string(), default)
    };
    if host.is_empty() || host.chars().any(char::is_whitespace) {
        return Err(tr("Nom de serveur invalide.", "Invalid server name.").into());
    }
    if port == 0 {
        return Err(tr("Port invalide.", "Invalid port.").into());
    }
    Ok((host, port))
}

/// Heure actuelle en secondes depuis 1970.
fn now_secs() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

#[derive(Debug, Clone)]
pub struct Found {
    pub chain: Vec<Vec<u8>>,
    /// `None` : la chaîne est de confiance ; `Some(raison)` : rejetée par la vérification.
    pub trust_error: Option<String>,
    pub version: String,
    pub cipher: String,
}

/// Accepte toute chaîne mais retient le verdict d'une vraie vérification (racines Mozilla, nom, dates).
#[derive(Debug)]
struct Recorder {
    inner: Arc<WebPkiServerVerifier>,
    verdict: Arc<Mutex<Option<String>>>,
}

impl ServerCertVerifier for Recorder {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if let Err(e) = self.inner.verify_server_cert(end_entity, intermediates, server_name, ocsp, now) {
            *self.verdict.lock().unwrap() = Some(e.to_string());
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// Autorités de confiance intégrées (racines Mozilla).
pub fn builtin_roots() -> RootCertStore {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    roots
}

/// Se connecte au serveur en TLS et récupère sa chaîne de certificats, vérifiée avec les autorités de confiance intégrées.
pub fn inspect(host: &str, port: u16, timeout: Duration) -> Result<Found, String> {
    inspect_with_roots(host, port, timeout, builtin_roots())
}

/// Verdict de vérification du certificat, rempli pendant la poignée de main (`None` : de confiance).
pub type Verdict = Arc<Mutex<Option<String>>>;

/// Configuration cliente qui accepte toute chaîne mais retient le verdict d'une vraie vérification (racines, nom, dates).
pub fn recording_config(roots: RootCertStore) -> Result<(Arc<ClientConfig>, Verdict), String> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let inner = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone()).build().map_err(|e| tf!("Vérification impossible : {e}", "Verification impossible: {e}"))?;
    let verdict = Arc::new(Mutex::new(None));
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Recorder { inner, verdict: verdict.clone() }))
        .with_no_client_auth();
    Ok((Arc::new(config), verdict))
}

/// Ce que la poignée de main a appris : chaîne, version, suite de chiffrement et verdict de confiance.
pub fn found_after_handshake(conn: &ClientConnection, verdict: &Verdict) -> Result<Found, String> {
    let chain: Vec<Vec<u8>> = conn.peer_certificates().map(|c| c.iter().map(|d| d.as_ref().to_vec()).collect()).unwrap_or_default();
    if chain.is_empty() {
        return Err(tr("Le serveur n'a présenté aucun certificat.", "The server presented no certificate.").into());
    }
    let version = conn.protocol_version().map(|v| format!("{v:?}").replace("TLSv1_", "TLS 1.")).unwrap_or_default();
    let cipher = conn.negotiated_cipher_suite().map(|c| format!("{:?}", c.suite())).unwrap_or_default();
    let trust_error = verdict.lock().unwrap().clone();
    Ok(Found { chain, trust_error, version, cipher })
}

/// Comme `inspect`, avec des autorités de confiance au choix (utile aux tests) : la connexion réussit même si le certificat est refusé, et le verdict de la vérification est conservé pour l'affichage.
pub fn inspect_with_roots(host: &str, port: u16, timeout: Duration, roots: RootCertStore) -> Result<Found, String> {
    let (config, verdict) = recording_config(roots)?;
    let name = ServerName::try_from(host.to_string()).map_err(|_| tr("Nom de serveur invalide.", "Invalid server name.").to_string())?;
    let addrs: Vec<_> = (host, port).to_socket_addrs().map_err(|_| tr("Ce nom de domaine est introuvable.", "This domain name cannot be found.").to_string())?.collect();
    if addrs.is_empty() {
        return Err(tr("Ce nom de domaine est introuvable.", "This domain name cannot be found.").into());
    }
    // Un nom peut avoir une adresse IPv6 et une IPv4 : on essaie chacune avant de renoncer.
    let mut last_error = None;
    let mut connected = None;
    for addr in &addrs {
        match TcpStream::connect_timeout(addr, timeout) {
            Ok(stream) => {
                connected = Some(stream);
                break;
            }
            Err(e) => last_error = Some(e),
        }
    }
    let mut tcp = match connected {
        Some(stream) => stream,
        None => {
            let e = last_error.expect("au moins une tentative");
            return Err(match e.kind() {
                std::io::ErrorKind::TimedOut => tr("Le serveur ne répond pas (délai dépassé).", "The server does not answer (timed out).").to_string(),
                std::io::ErrorKind::ConnectionRefused => tr("Connexion refusée : aucun service n'écoute sur ce port.", "Connection refused: no service is listening on this port.").to_string(),
                _ => tf!("Connexion impossible : {e}", "Connection impossible: {e}"),
            });
        }
    };
    tcp.set_read_timeout(Some(timeout)).ok();
    tcp.set_write_timeout(Some(timeout)).ok();
    let mut conn = ClientConnection::new(config, name).map_err(|e| e.to_string())?;
    while conn.is_handshaking() {
        conn.complete_io(&mut tcp).map_err(|e| tf!("Échange TLS impossible (ce port ne parle peut-être pas TLS) : {e}", "TLS exchange impossible (this port may not speak TLS): {e}"))?;
    }
    let found = found_after_handshake(&conn, &verdict)?;
    conn.send_close_notify();
    let _ = conn.complete_io(&mut tcp);
    let _ = tcp.flush();
    Ok(found)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertInfo {
    pub subject: String,
    pub issuer: String,
    pub not_before: i64,
    pub not_after: i64,
    pub names: Vec<String>,
    pub key: String,
    pub signature: String,
    pub serial: String,
    pub sha256: String,
    pub self_signed: bool,
    pub is_ca: bool,
}

/// Nom lisible d'un algorithme de signature d'après son identifiant (OID).
pub(crate) fn signature_name(oid: &str) -> String {
    match oid {
        "1.2.840.113549.1.1.11" => tr("RSA avec SHA-256", "RSA with SHA-256"),
        "1.2.840.113549.1.1.12" => tr("RSA avec SHA-384", "RSA with SHA-384"),
        "1.2.840.113549.1.1.13" => tr("RSA avec SHA-512", "RSA with SHA-512"),
        "1.2.840.113549.1.1.5" => tr("RSA avec SHA-1 (obsolète)", "RSA with SHA-1 (obsolete)"),
        "1.2.840.113549.1.1.4" => tr("RSA avec MD5 (obsolète)", "RSA with MD5 (obsolete)"),
        "1.2.840.113549.1.1.10" => "RSA-PSS",
        "1.2.840.10045.4.3.2" => tr("ECDSA avec SHA-256", "ECDSA with SHA-256"),
        "1.2.840.10045.4.3.3" => tr("ECDSA avec SHA-384", "ECDSA with SHA-384"),
        "1.2.840.10045.4.3.4" => tr("ECDSA avec SHA-512", "ECDSA with SHA-512"),
        "1.3.101.112" => "Ed25519",
        other => return format!("OID {other}"),
    }
    .to_string()
}

/// Nom lisible de la clé publique d'un certificat : « RSA 2048 bits », « ECDSA P-256 », « Ed25519 ».
pub(crate) fn key_description(spki: &SubjectPublicKeyInfo) -> String {
    match spki.algorithm.algorithm.to_id_string().as_str() {
        "1.2.840.113549.1.1.1" => match spki.parsed() {
            Ok(x509_parser::public_key::PublicKey::RSA(r)) => format!("RSA {} bits", r.key_size()),
            _ => "RSA".into(),
        },
        "1.2.840.10045.2.1" => {
            let curve = spki.algorithm.parameters.as_ref().and_then(|p| p.as_oid().ok()).map(|o| o.to_id_string()).unwrap_or_default();
            match curve.as_str() {
                "1.2.840.10045.3.1.7" => "ECDSA P-256".into(),
                "1.3.132.0.34" => "ECDSA P-384".into(),
                "1.3.132.0.35" => "ECDSA P-521".into(),
                _ => "ECDSA".into(),
            }
        }
        "1.3.101.112" => "Ed25519".into(),
        other => format!("OID {other}"),
    }
}

/// Décode un certificat X.509 : sujet, émetteur, validité, noms alternatifs, clé, signature et empreinte.
pub fn parse_cert(der: &[u8]) -> Result<CertInfo, String> {
    let (_, cert) = parse_x509_certificate(der).map_err(|e| tf!("Certificat illisible : {e}", "Unreadable certificate: {e}"))?;
    let mut names = Vec::new();
    if let Ok(Some(san)) = cert.subject_alternative_name() {
        for n in &san.value.general_names {
            match n {
                GeneralName::DNSName(d) => names.push((*d).to_string()),
                GeneralName::IPAddress(b) if b.len() == 4 => names.push(format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3])),
                GeneralName::IPAddress(b) if b.len() == 16 => {
                    let mut a = [0u8; 16];
                    a.copy_from_slice(b);
                    names.push(std::net::Ipv6Addr::from(a).to_string());
                }
                _ => {}
            }
        }
    }
    let key = key_description(cert.public_key());
    let digest = Sha256::digest(der);
    let sha256 = digest.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":");
    Ok(CertInfo {
        subject: cert.subject().to_string(),
        issuer: cert.issuer().to_string(),
        not_before: cert.validity().not_before.timestamp(),
        not_after: cert.validity().not_after.timestamp(),
        names,
        key,
        signature: signature_name(&cert.signature_algorithm.algorithm.to_id_string()),
        serial: cert.raw_serial_as_string(),
        sha256,
        self_signed: cert.subject() == cert.issuer(),
        is_ca: cert.is_ca(),
    })
}

/// Date `AAAA-MM-JJ` (UTC) d'un horodatage Unix.
pub fn date(ts: i64) -> String {
    let days = ts.div_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    format!("{:04}-{:02}-{:02}", if m <= 2 { y + 1 } else { y }, m, d)
}

/// Nombre de jours entiers avant l'expiration (négatif si elle est passée).
pub fn days_left(not_after: i64, now: i64) -> i64 {
    (not_after - now).div_euclid(86_400)
}

/// Phrase sur l'échéance : expiré depuis N jours, expire aujourd'hui, dans N jours.
pub fn expiry_text(days: i64) -> String {
    match days {
        d if d < 0 => tf!("expiré depuis {} jour(s)", "expired {} day(s) ago", -d),
        0 => tr("expire aujourd'hui", "expires today").to_string(),
        d if d <= 14 => tf!("expire dans {d} jour(s) : à renouveler en urgence", "expires in {d} day(s): renew urgently"),
        d if d <= 30 => tf!("expire dans {d} jours : à renouveler bientôt", "expires in {d} days: renew soon"),
        d => tf!("valable encore {d} jours", "still valid for {d} days"),
    }
}

/// Traduit l'erreur de vérification de rustls en phrase claire.
pub fn explain_trust(error: &str) -> String {
    let e = error.to_ascii_lowercase();
    if e.contains("expired") {
        tr("Certificat expiré.", "Certificate expired.").into()
    } else if e.contains("notvalidyet") || e.contains("not valid yet") {
        tr("Certificat pas encore valable (date de début dans le futur, ou horloge de cet ordinateur en retard).", "Certificate not valid yet (start date in the future, or this computer's clock is behind).").into()
    } else if e.contains("unknownissuer") || e.contains("unknown issuer") {
        tr("Émetteur inconnu : certificat auto-signé, ou autorité absente des racines de confiance (chaîne incomplète côté serveur, ou autorité privée).", "Unknown issuer: self-signed certificate, or authority missing from the trusted roots (incomplete chain on the server side, or private authority).").into()
    } else if e.contains("notvalidforname") || e.contains("not valid for name") || e.contains("notvalidfor") {
        tr("Le certificat n'est pas valable pour ce nom de serveur.", "The certificate is not valid for this server name.").into()
    } else if e.contains("causedasendentity") {
        tr("Certificat de serveur marqué comme autorité de certification (CA:TRUE), typique d'un certificat auto-signé créé avec openssl : les navigateurs le refusent aussi.", "Server certificate flagged as a certificate authority (CA:TRUE), typical of a self-signed certificate created with openssl: browsers refuse it too.").into()
    } else if e.contains("revoked") {
        tr("Certificat révoqué.", "Certificate revoked.").into()
    } else {
        tf!("Rejeté : {error}", "Rejected: {error}")
    }
}

/// Tableau de surveillance : un serveur par ligne, les plus proches de l'expiration d'abord.
pub fn render_watch(targets: &[(String, u16)], results: &[Result<Found, String>], now: i64) -> Output {
    struct Line {
        days: Option<i64>,
        cells: Vec<String>,
    }
    let mut lines: Vec<Line> = Vec::new();
    let (mut urgent, mut untrusted, mut failed) = (0, 0, 0);
    for ((host, port), result) in targets.iter().zip(results) {
        let name = if *port == 443 { host.clone() } else { format!("{host}:{port}") };
        match result {
            Err(e) => {
                failed += 1;
                lines.push(Line { days: None, cells: vec![name, tr("Injoignable", "Unreachable").into(), "—".into(), "—".into(), "—".into(), e.clone()] });
            }
            Ok(found) => {
                let leaf = found.chain.first().and_then(|d| parse_cert(d).ok());
                let days = leaf.as_ref().map(|c| days_left(c.not_after, now));
                if days.is_some_and(|d| d <= 30) {
                    urgent += 1;
                }
                let trust = match &found.trust_error {
                    None => tr("De confiance", "Trusted").to_string(),
                    Some(e) => {
                        untrusted += 1;
                        tf!("NON : {}", "NO: {}", explain_trust(e))
                    }
                };
                lines.push(Line {
                    days,
                    cells: vec![
                        name,
                        trust,
                        leaf.as_ref().map_or("—".into(), |c| date(c.not_after)),
                        days.map_or("—".into(), |d| d.to_string()),
                        leaf.as_ref().map_or("—".into(), |c| c.issuer.clone()),
                        found.version.clone(),
                    ],
                });
            }
        }
    }
    lines.sort_by_key(|l| l.days.unwrap_or(i64::MIN));
    let mut grid = Grid::new(&[tr("Serveur", "Server"), tr("Confiance", "Trust"), tr("Expire le", "Expires on"), tr("Jours restants", "Days left"), tr("Émetteur", "Issuer"), tr("Protocole", "Protocol")]);
    for l in lines {
        grid.push(l.cells);
    }
    let mut text = Vec::new();
    if urgent > 0 {
        text.push(tf!("{urgent} certificat(s) expirent dans 30 jours ou moins (ou sont déjà expirés) : à renouveler.", "{urgent} certificate(s) expire within 30 days or less (or have already expired): renew them."));
    }
    if untrusted > 0 {
        text.push(tf!("{untrusted} certificat(s) ne sont pas de confiance.", "{untrusted} certificate(s) are not trusted."));
    }
    if text.is_empty() && failed == 0 {
        text.push(tr("Tous les certificats sont valides pour plus de 30 jours.", "All certificates are valid for more than 30 days.").into());
    }
    Output::table(vec![
        (tr("Serveurs vérifiés", "Servers checked").to_string(), targets.len().to_string()),
        (tr("À renouveler (30 jours ou moins)", "To renew (30 days or less)").into(), urgent.to_string()),
        (tr("Non fiables", "Untrusted").into(), untrusted.to_string()),
        (tr("Injoignables", "Unreachable").into(), failed.to_string()),
    ])
    .with_grid(grid)
    .with_text(text.join("\n"))
}

/// Présente le résultat : verdict de confiance, certificat du serveur, chaîne complète et alertes (expiration proche, nom non couvert, signature faible…).
pub fn render(host: &str, port: u16, found: &Found, now: i64) -> Output {
    let parsed: Vec<Result<CertInfo, String>> = found.chain.iter().map(|d| parse_cert(d)).collect();
    let leaf = parsed.first().and_then(|r| r.as_ref().ok());
    let mut rows = vec![(tr("Serveur", "Server").to_string(), format!("{host}:{port}"))];
    match &found.trust_error {
        None => rows.push((tr("Confiance", "Trust").to_string(), tr("Certificat de confiance : chaîne valide, nom correct, dates en cours.", "Trusted certificate: valid chain, correct name, current dates.").to_string())),
        Some(e) => rows.push((tr("Confiance", "Trust").to_string(), tf!("NON DE CONFIANCE : {}", "NOT TRUSTED: {}", explain_trust(e)))),
    }
    if let Some(c) = leaf {
        let days = days_left(c.not_after, now);
        rows.push((tr("Expiration", "Expiry").to_string(), format!("{} ({})", date(c.not_after), expiry_text(days))));
        rows.push((tr("Valable à partir du", "Valid from").to_string(), date(c.not_before)));
        rows.push((tr("Sujet", "Subject").to_string(), c.subject.clone()));
        rows.push((tr("Émetteur", "Issuer").to_string(), c.issuer.clone()));
        rows.push((tr("Noms couverts", "Covered names").to_string(), if c.names.is_empty() { tr("aucun (nom lu dans le sujet seulement)", "none (name read from the subject only)").to_string() } else { c.names.join(", ") }));
        rows.push((tr("Clé publique", "Public key").to_string(), c.key.clone()));
        rows.push((tr("Signature", "Signature").to_string(), c.signature.clone()));
        rows.push((tr("Empreinte SHA-256", "SHA-256 fingerprint").to_string(), c.sha256.clone()));
    }
    rows.push((tr("Protocole négocié", "Negotiated protocol").to_string(), found.version.clone()));
    rows.push((tr("Suite de chiffrement", "Cipher suite").to_string(), found.cipher.clone()));
    rows.push((tr("Certificats dans la chaîne", "Certificates in the chain").to_string(), found.chain.len().to_string()));

    let mut grid = Grid::new(&[tr("Rang", "Rank"), tr("Sujet", "Subject"), tr("Émetteur", "Issuer"), tr("Valable jusqu'au", "Valid until"), tr("Jours restants", "Days left"), tr("Clé", "Key")]);
    for (i, r) in parsed.iter().enumerate() {
        match r {
            Ok(c) => grid.push(vec![
                match i {
                    0 => tr("Serveur", "Server").to_string(),
                    n if c.self_signed => tf!("{n} (racine)", "{n} (root)"),
                    n => tf!("{n} (intermédiaire)", "{n} (intermediate)"),
                },
                c.subject.clone(),
                c.issuer.clone(),
                date(c.not_after),
                days_left(c.not_after, now).to_string(),
                c.key.clone(),
            ]),
            Err(e) => grid.push(vec![i.to_string(), e.clone(), String::new(), String::new(), String::new(), String::new()]),
        }
    }
    let mut notes = Vec::new();
    if let Some(c) = leaf {
        if c.self_signed {
            notes.push(tr("Le certificat du serveur est auto-signé : les navigateurs afficheront un avertissement.", "The server certificate is self-signed: browsers will show a warning.").to_string());
        }
        if c.signature.contains("obsolète") || c.signature.contains("obsolete") {
            notes.push(tr("La signature utilise un algorithme obsolète.", "The signature uses an obsolete algorithm.").to_string());
        }
        if c.key.starts_with("RSA ") && c.key.split_whitespace().nth(1).and_then(|b| b.parse::<u32>().ok()).is_some_and(|b| b < 2048) {
            notes.push(tr("Clé RSA de moins de 2048 bits : trop faible.", "RSA key under 2048 bits: too weak.").to_string());
        }
    }
    if found.version.contains("1.0") || found.version.contains("1.1") {
        notes.push(tr("Protocole ancien négocié.", "Old protocol negotiated.").to_string());
    }
    Output::table(rows).with_grid(grid).with_text(notes.join("\n"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{CertificateParams, DnType, KeyPair};
    use std::net::TcpListener;
    use std::thread;

    fn make_cert(names: &[&str], not_after_year: i32) -> (Vec<u8>, Vec<u8>) {
        let mut params = CertificateParams::new(names.iter().map(|s| s.to_string()).collect::<Vec<_>>()).unwrap();
        params.distinguished_name.push(DnType::CommonName, names[0]);
        params.not_before = rcgen::date_time_ymd(2020, 1, 1);
        params.not_after = rcgen::date_time_ymd(not_after_year, 1, 1);
        let key = KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();
        (cert.der().to_vec(), key.serialize_der())
    }

    fn serve_tls(cert: Vec<u8>, key: Vec<u8>) -> u16 {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![CertificateDer::from(cert)], rustls::pki_types::PrivateKeyDer::try_from(key).unwrap())
            .unwrap();
        let config = Arc::new(config);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        thread::spawn(move || {
            while let Ok((mut s, _)) = listener.accept() {
                let mut conn = rustls::ServerConnection::new(config.clone()).unwrap();
                while conn.is_handshaking() {
                    if conn.complete_io(&mut s).is_err() {
                        break;
                    }
                }
                let _ = conn.complete_io(&mut s);
            }
        });
        port
    }

    #[test]
    fn the_probe_option_adds_versions_and_suites_to_the_result() {
        let (cert, key) = make_cert(&["localhost"], 2090);
        let port = serve_tls(cert, key);
        let base = Input::new().with("host", format!("127.0.0.1:{port}"));
        let plain = TlsCert.run(&base).unwrap();
        assert!(!plain.table.iter().any(|e| e.label == "Évaluation TLS"), "pas de test sans la case");
        let probed = TlsCert.run(&base.clone().with("probe", true)).unwrap();
        let value = |label: &str| probed.table.iter().find(|e| e.label == label).map(|e| e.value.clone());
        assert_eq!(value("Versions de TLS acceptées").as_deref(), Some("TLS 1.3, TLS 1.2"));
        assert_eq!(value("Évaluation TLS").as_deref(), Some("Bonne"));
        assert!(probed.text.contains("Suites acceptées"), "{}", probed.text);
        assert!(probed.table.len() > plain.table.len() && probed.grid.is_some(), "le certificat et la chaîne restent affichés");
        let both = TlsCert.run(&base.with("probe", true).with("more", "exemple.com"));
        assert!(matches!(both, Err(UtilityError::InvalidInput(m)) if m.contains("un seul serveur")));
    }

    #[test]
    fn targets_are_parsed() {
        assert_eq!(parse_target("exemple.com", None).unwrap(), ("exemple.com".into(), 443));
        assert_eq!(parse_target("exemple.com:8443", None).unwrap(), ("exemple.com".into(), 8443));
        assert_eq!(parse_target("https://exemple.com/a/b?x=1", None).unwrap(), ("exemple.com".into(), 443));
        assert_eq!(parse_target("https://exemple.com:444/", Some(1)).unwrap(), ("exemple.com".into(), 444));
        assert_eq!(parse_target("exemple.com", Some(993)).unwrap(), ("exemple.com".into(), 993));
        assert_eq!(parse_target("[::1]:8443", None).unwrap(), ("::1".into(), 8443));
        assert_eq!(parse_target("::1", None).unwrap(), ("::1".into(), 443));
        assert!(parse_target("", None).is_err());
        assert!(parse_target("a:xx", None).is_err());
        assert!(parse_target("[::1", None).is_err());
    }

    #[test]
    fn dates_are_computed_without_a_calendar_library() {
        assert_eq!(date(0), "1970-01-01");
        assert_eq!(date(951_782_400), "2000-02-29");
        assert_eq!(date(1_700_000_000), "2023-11-14");
        assert_eq!(days_left(86_400 * 10, 0), 10);
        assert_eq!(days_left(0, 86_400 * 3), -3);
    }

    #[test]
    fn a_certificate_is_parsed() {
        let (der, _) = make_cert(&["localhost", "exemple.test"], 2099);
        let c = parse_cert(&der).unwrap();
        assert!(c.subject.contains("CN=localhost"), "{}", c.subject);
        assert!(c.self_signed);
        assert_eq!(c.names, vec!["localhost", "exemple.test"]);
        assert_eq!(date(c.not_before), "2020-01-01");
        assert_eq!(date(c.not_after), "2099-01-01");
        assert_eq!(c.key, "ECDSA P-256");
        assert_eq!(c.signature, "ECDSA avec SHA-256");
        assert_eq!(c.sha256.split(':').count(), 32);
        // L'empreinte doit correspondre à un calcul indépendant du même octet-à-octet.
        let expected = Sha256::digest(&der).iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":");
        assert_eq!(c.sha256, expected);
        assert!(parse_cert(b"pas un certificat").is_err());
    }

    #[test]
    fn a_self_signed_server_is_read_and_reported_untrusted() {
        let (cert, key) = make_cert(&["localhost"], 2099);
        let port = serve_tls(cert.clone(), key);
        let found = inspect("localhost", port, Duration::from_secs(5)).unwrap();
        assert_eq!(found.chain.len(), 1);
        assert_eq!(found.chain[0], cert);
        assert!(found.trust_error.is_some());
        assert!(found.version.starts_with("TLS 1."), "{}", found.version);
        let out = render("localhost", port, &found, now_secs());
        let confiance = out.table.iter().find(|e| e.label == "Confiance").unwrap();
        assert!(confiance.value.starts_with("NON DE CONFIANCE"), "{}", confiance.value);
        assert!(confiance.value.contains("Émetteur inconnu"), "{}", confiance.value);
        assert!(out.text.contains("auto-signé"));
    }

    #[test]
    fn a_trusted_chain_is_accepted_when_the_root_is_known() {
        let (cert, key) = make_cert(&["localhost"], 2099);
        let port = serve_tls(cert.clone(), key);
        let mut roots = RootCertStore::empty();
        roots.add(CertificateDer::from(cert)).unwrap();
        let found = inspect_with_roots("localhost", port, Duration::from_secs(5), roots).unwrap();
        assert_eq!(found.trust_error, None, "{:?}", found.trust_error);
        let out = render("localhost", port, &found, now_secs());
        assert!(out.table.iter().any(|e| e.label == "Confiance" && e.value.starts_with("Certificat de confiance")));
    }

    #[test]
    fn an_expired_certificate_is_reported_with_days() {
        let (cert, key) = make_cert(&["localhost"], 2021);
        let port = serve_tls(cert.clone(), key);
        let mut roots = RootCertStore::empty();
        roots.add(CertificateDer::from(cert)).unwrap();
        let found = inspect_with_roots("localhost", port, Duration::from_secs(5), roots).unwrap();
        let out = render("localhost", port, &found, now_secs());
        let confiance = out.table.iter().find(|e| e.label == "Confiance").unwrap();
        assert!(confiance.value.contains("expiré"), "{}", confiance.value);
        let exp = out.table.iter().find(|e| e.label == "Expiration").unwrap();
        assert!(exp.value.contains("expiré depuis"), "{}", exp.value);
    }

    #[test]
    fn a_ca_certificate_used_as_server_certificate_is_explained() {
        let mut params = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let key = KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();
        let port = serve_tls(cert.der().to_vec(), key.serialize_der());
        let mut roots = RootCertStore::empty();
        roots.add(cert.der().clone()).unwrap();
        let found = inspect_with_roots("localhost", port, Duration::from_secs(5), roots).unwrap();
        let out = render("localhost", port, &found, now_secs());
        let confiance = out.table.iter().find(|e| e.label == "Confiance").unwrap();
        assert!(confiance.value.contains("CA:TRUE"), "{}", confiance.value);
    }

    #[test]
    fn a_wrong_name_is_reported() {
        let (cert, key) = make_cert(&["autre.test"], 2099);
        let port = serve_tls(cert.clone(), key);
        let mut roots = RootCertStore::empty();
        roots.add(CertificateDer::from(cert)).unwrap();
        let found = inspect_with_roots("localhost", port, Duration::from_secs(5), roots).unwrap();
        let out = render("localhost", port, &found, now_secs());
        let confiance = out.table.iter().find(|e| e.label == "Confiance").unwrap();
        assert!(confiance.value.contains("pas valable pour ce nom"), "{}", confiance.value);
    }

    #[test]
    fn a_non_tls_port_and_a_closed_port_give_readable_errors() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        thread::spawn(move || {
            if let Ok((mut s, _)) = l.accept() {
                let _ = s.write_all(b"SSH-2.0-test\r\n");
            }
        });
        let err = inspect("localhost", port, Duration::from_secs(3)).unwrap_err();
        assert!(err.contains("TLS"), "{err}");
        let closed = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let err = inspect("localhost", closed, Duration::from_secs(3)).unwrap_err();
        assert!(err.contains("refusée") || err.contains("impossible"), "{err}");
    }

    #[test]
    fn trust_errors_are_translated() {
        assert!(explain_trust("invalid peer certificate: Expired").contains("expiré"));
        assert!(explain_trust("invalid peer certificate: UnknownIssuer").contains("Émetteur inconnu"));
        assert!(explain_trust("invalid peer certificate: NotValidForName").contains("nom de serveur"));
        assert!(explain_trust("invalid peer certificate: Other(OtherError(CaUsedAsEndEntity))").contains("CA:TRUE"));
        assert!(explain_trust("autre chose").starts_with("Rejeté"));
    }

    #[test]
    fn the_watch_table_is_sorted_by_expiry_and_counts_problems() {
        let targets = vec![("a.fr".to_string(), 443), ("b.fr".to_string(), 8443)];
        let results: Vec<Result<Found, String>> = vec![
            Err("Connexion impossible".into()),
            Ok(Found { chain: vec![], trust_error: Some("invalid peer certificate: UnknownIssuer".into()), version: "TLS 1.3".into(), cipher: String::new() }),
        ];
        let out = render_watch(&targets, &results, 0);
        let grid = out.grid.unwrap();
        assert_eq!(grid.rows.len(), 2);
        assert_eq!(grid.rows[0][0], "a.fr");
        assert_eq!(grid.rows[0][1], "Injoignable");
        assert!(grid.rows[1][0].ends_with(":8443") && grid.rows[1][1].starts_with("NON"));
        assert_eq!(out.table[2].value, "1");
        assert_eq!(out.table[3].value, "1");
    }

    #[test]
    fn english_report_has_english_labels_and_verdicts() {
        use multitool_core::i18n::{with_lang, Lang};
        let (cert, key) = make_cert(&["localhost"], 2099);
        let port = serve_tls(cert, key);
        let found = inspect("localhost", port, Duration::from_secs(5)).unwrap();
        let out = with_lang(Lang::En, || render("localhost", port, &found, now_secs()));
        let trust = out.table.iter().find(|e| e.label == "Trust").expect("Trust row");
        assert!(trust.value.starts_with("NOT TRUSTED"), "{}", trust.value);
        assert!(trust.value.contains("Unknown issuer"), "{}", trust.value);
        assert!(out.text.contains("self-signed"), "{}", out.text);
        for label in ["Server", "Expiry", "Valid from", "Subject", "Issuer", "Covered names", "Public key", "Signature", "Negotiated protocol", "Cipher suite", "Certificates in the chain"] {
            assert!(out.table.iter().any(|e| e.label == label), "{label} missing: {:?}", out.table);
        }
        assert_eq!(out.grid.as_ref().unwrap().columns, ["Rank", "Subject", "Issuer", "Valid until", "Days left", "Key"]);
        assert_eq!(out.grid.as_ref().unwrap().rows[0][0], "Server");
        with_lang(Lang::En, || {
            assert_eq!(expiry_text(-3), "expired 3 day(s) ago");
            assert_eq!(expiry_text(10), "expires in 10 day(s): renew urgently");
            assert_eq!(expiry_text(90), "still valid for 90 days");
            assert!(explain_trust("InvalidCertificate(Expired)").starts_with("Certificate expired"));
        });
        let obsolete = with_lang(Lang::En, || signature_name("1.2.840.113549.1.1.5"));
        assert_eq!(obsolete, "RSA with SHA-1 (obsolete)");
    }
}
