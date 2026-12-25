//! Test actif d'un serveur TLS : quelles versions du protocole (SSL 3.0 à TLS 1.3) et quelles suites de chiffrement accepte-t-il ?
//!
//! Chaque essai envoie un « ClientHello » écrit à la main qui ne propose qu'une version et qu'une suite. Le serveur répond par
//! un « ServerHello » (il accepte) ou par une alerte ou une fermeture (il refuse). La connexion est refermée aussitôt, sans
//! terminer la négociation : aucune donnée n'est échangée. Quelques dizaines de connexions courtes suffisent.

use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::Duration;

use multitool_core::i18n::tr;
use multitool_core::tf;

/// Solidité d'une suite de chiffrement, de la meilleure à la pire (l'ordre sert au tri et au verdict).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Strength {
    /// Confidentialité persistante et chiffrement authentifié (AES-GCM, ChaCha20) : TLS 1.3 et ECDHE + AEAD.
    Strong,
    /// Confidentialité persistante, mais mode CBC ou groupe DHE à vérifier : acceptable, à retirer quand c'est possible.
    Fair,
    /// Sans confidentialité persistante (RSA statique) ou 3DES (attaque SWEET32).
    Weak,
    /// RC4, NULL, EXPORT, DES ou anonyme : à désactiver sans attendre.
    Broken,
}

impl Strength {
    pub fn label(self) -> &'static str {
        match self {
            Strength::Strong => tr("Fort", "Strong"),
            Strength::Fair => tr("Correct", "Fair"),
            Strength::Weak => tr("Faible", "Weak"),
            Strength::Broken => tr("Dangereux", "Dangerous"),
        }
    }
}

/// Suite de chiffrement connue : code, nom officiel, version minimale du protocole et solidité.
#[derive(Debug)]
pub struct Suite {
    pub code: u16,
    pub name: &'static str,
    /// 0x0303 (TLS 1.2) ou 0x0304 (TLS 1.3).
    pub version: u16,
    pub strength: Strength,
}

const fn suite(code: u16, name: &'static str, version: u16, strength: Strength) -> Suite {
    Suite { code, name, version, strength }
}

const T12: u16 = 0x0303;
const T13: u16 = 0x0304;

/// Suites essayées une par une (TLS 1.3, puis TLS 1.2 des plus sûres aux plus dangereuses).
pub const SUITES: &[Suite] = &[
    suite(0x1301, "TLS_AES_128_GCM_SHA256", T13, Strength::Strong),
    suite(0x1302, "TLS_AES_256_GCM_SHA384", T13, Strength::Strong),
    suite(0x1303, "TLS_CHACHA20_POLY1305_SHA256", T13, Strength::Strong),
    suite(0xc02b, "ECDHE_ECDSA_AES_128_GCM_SHA256", T12, Strength::Strong),
    suite(0xc02c, "ECDHE_ECDSA_AES_256_GCM_SHA384", T12, Strength::Strong),
    suite(0xc02f, "ECDHE_RSA_AES_128_GCM_SHA256", T12, Strength::Strong),
    suite(0xc030, "ECDHE_RSA_AES_256_GCM_SHA384", T12, Strength::Strong),
    suite(0xcca8, "ECDHE_RSA_CHACHA20_POLY1305", T12, Strength::Strong),
    suite(0xcca9, "ECDHE_ECDSA_CHACHA20_POLY1305", T12, Strength::Strong),
    suite(0x009e, "DHE_RSA_AES_128_GCM_SHA256", T12, Strength::Fair),
    suite(0x009f, "DHE_RSA_AES_256_GCM_SHA384", T12, Strength::Fair),
    suite(0xccaa, "DHE_RSA_CHACHA20_POLY1305", T12, Strength::Fair),
    suite(0xc023, "ECDHE_ECDSA_AES_128_CBC_SHA256", T12, Strength::Fair),
    suite(0xc024, "ECDHE_ECDSA_AES_256_CBC_SHA384", T12, Strength::Fair),
    suite(0xc027, "ECDHE_RSA_AES_128_CBC_SHA256", T12, Strength::Fair),
    suite(0xc028, "ECDHE_RSA_AES_256_CBC_SHA384", T12, Strength::Fair),
    suite(0xc009, "ECDHE_ECDSA_AES_128_CBC_SHA", T12, Strength::Fair),
    suite(0xc00a, "ECDHE_ECDSA_AES_256_CBC_SHA", T12, Strength::Fair),
    suite(0xc013, "ECDHE_RSA_AES_128_CBC_SHA", T12, Strength::Fair),
    suite(0xc014, "ECDHE_RSA_AES_256_CBC_SHA", T12, Strength::Fair),
    suite(0x0067, "DHE_RSA_AES_128_CBC_SHA256", T12, Strength::Fair),
    suite(0x006b, "DHE_RSA_AES_256_CBC_SHA256", T12, Strength::Fair),
    suite(0x0033, "DHE_RSA_AES_128_CBC_SHA", T12, Strength::Fair),
    suite(0x0039, "DHE_RSA_AES_256_CBC_SHA", T12, Strength::Fair),
    suite(0x009c, "RSA_AES_128_GCM_SHA256", T12, Strength::Weak),
    suite(0x009d, "RSA_AES_256_GCM_SHA384", T12, Strength::Weak),
    suite(0x003c, "RSA_AES_128_CBC_SHA256", T12, Strength::Weak),
    suite(0x003d, "RSA_AES_256_CBC_SHA256", T12, Strength::Weak),
    suite(0x002f, "RSA_AES_128_CBC_SHA", T12, Strength::Weak),
    suite(0x0035, "RSA_AES_256_CBC_SHA", T12, Strength::Weak),
    suite(0xc012, "ECDHE_RSA_3DES_EDE_CBC_SHA", T12, Strength::Weak),
    suite(0x0016, "DHE_RSA_3DES_EDE_CBC_SHA", T12, Strength::Weak),
    suite(0x000a, "RSA_3DES_EDE_CBC_SHA", T12, Strength::Weak),
    suite(0xc011, "ECDHE_RSA_RC4_128_SHA", T12, Strength::Broken),
    suite(0xc007, "ECDHE_ECDSA_RC4_128_SHA", T12, Strength::Broken),
    suite(0x0005, "RSA_RC4_128_SHA", T12, Strength::Broken),
    suite(0x0004, "RSA_RC4_128_MD5", T12, Strength::Broken),
    suite(0x0009, "RSA_DES_CBC_SHA", T12, Strength::Broken),
    suite(0x0008, "RSA_EXPORT_DES40_CBC_SHA", T12, Strength::Broken),
    suite(0x0003, "RSA_EXPORT_RC4_40_MD5", T12, Strength::Broken),
    suite(0x0006, "RSA_EXPORT_RC2_CBC_40_MD5", T12, Strength::Broken),
    suite(0x0001, "RSA_NULL_MD5", T12, Strength::Broken),
    suite(0x0002, "RSA_NULL_SHA", T12, Strength::Broken),
    suite(0x003b, "RSA_NULL_SHA256", T12, Strength::Broken),
    suite(0xc010, "ECDHE_RSA_NULL_SHA", T12, Strength::Broken),
    suite(0xc006, "ECDHE_ECDSA_NULL_SHA", T12, Strength::Broken),
    suite(0x0018, "DH_ANON_RC4_128_MD5", T12, Strength::Broken),
    suite(0x0034, "DH_ANON_AES_128_CBC_SHA", T12, Strength::Broken),
    suite(0x003a, "DH_ANON_AES_256_CBC_SHA", T12, Strength::Broken),
    suite(0xc018, "ECDH_ANON_AES_128_CBC_SHA", T12, Strength::Broken),
    suite(0xc019, "ECDH_ANON_AES_256_CBC_SHA", T12, Strength::Broken),
];

/// Versions du protocole essayées, de la plus ancienne à la plus récente.
pub const VERSIONS: [(u16, &str); 5] = [(0x0300, "SSL 3.0"), (0x0301, "TLS 1.0"), (0x0302, "TLS 1.1"), (0x0303, "TLS 1.2"), (0x0304, "TLS 1.3")];

/// Suites proposées pour savoir si une version est acceptée (un échantillon large de ce qu'un serveur de l'époque connaît).
fn probe_suites(version: u16) -> &'static [u16] {
    const LEGACY: [u16; 12] = [0xc014, 0xc013, 0xc00a, 0xc009, 0x0039, 0x0033, 0x0035, 0x002f, 0x000a, 0x0016, 0x0005, 0x0004];
    const TLS12: [u16; 18] = [
        0xc02f, 0xc030, 0xc02b, 0xc02c, 0xcca8, 0xcca9, 0x009e, 0x009f, 0xc027, 0xc028, 0xc013, 0xc014, 0x009c, 0x009d, 0x003c, 0x002f, 0x0035, 0x000a,
    ];
    const TLS13: [u16; 3] = [0x1301, 0x1302, 0x1303];
    match version {
        0x0304 => &TLS13,
        0x0303 => &TLS12,
        _ => &LEGACY,
    }
}

/// Ce que le serveur a répondu à un ClientHello.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reply {
    /// ServerHello : version et suite choisies (la version tient compte de l'extension `supported_versions` de TLS 1.3).
    Hello { version: u16, suite: u16 },
    /// Alerte (code de l'alerte) : le serveur refuse.
    Alert(u8),
    /// Fermeture sans explication ou réponse qui n'est pas du TLS.
    Other,
}

fn push_u16(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_be_bytes());
}

fn extension(out: &mut Vec<u8>, kind: u16, data: &[u8]) {
    push_u16(out, kind);
    push_u16(out, data.len() as u16);
    out.extend_from_slice(data);
}

/// ClientHello (enregistrement TLS complet) qui propose `suites` pour la version `version`. `host` sert à l'extension SNI quand ce
/// n'est pas une adresse IP ; `random` est l'aléa de 32 octets du client.
pub fn client_hello(host: &str, version: u16, suites: &[u16], random: &[u8; 32]) -> Vec<u8> {
    let tls13 = version == 0x0304;
    let client_version = if tls13 { 0x0303 } else { version };
    let mut body = Vec::new();
    push_u16(&mut body, client_version);
    body.extend_from_slice(random);
    body.push(0); // pas d'identifiant de session
    push_u16(&mut body, (suites.len() * 2) as u16);
    for suite in suites {
        push_u16(&mut body, *suite);
    }
    body.extend_from_slice(&[1, 0]); // aucune compression

    let mut exts = Vec::new();
    if !host.is_empty() && host.parse::<IpAddr>().is_err() {
        let name = host.as_bytes();
        let mut sni = Vec::new();
        push_u16(&mut sni, (name.len() + 3) as u16);
        sni.push(0);
        push_u16(&mut sni, name.len() as u16);
        sni.extend_from_slice(name);
        extension(&mut exts, 0x0000, &sni);
    }
    extension(&mut exts, 0x000b, &[1, 0]); // formats de points : non compressé
    extension(&mut exts, 0x000a, &[0x00, 0x08, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18, 0x00, 0x19]); // x25519, P-256, P-384, P-521
    let schemes: [u16; 11] = [0x0601, 0x0603, 0x0501, 0x0503, 0x0401, 0x0403, 0x0804, 0x0805, 0x0806, 0x0201, 0x0203];
    let mut sig = Vec::new();
    push_u16(&mut sig, (schemes.len() * 2) as u16);
    for scheme in schemes {
        push_u16(&mut sig, scheme);
    }
    extension(&mut exts, 0x000d, &sig);
    extension(&mut exts, 0xff01, &[0]); // renegotiation_info : évite d'ajouter la suite SCSV
    if tls13 {
        extension(&mut exts, 0x002b, &[2, 0x03, 0x04]);
        let mut share = Vec::new();
        push_u16(&mut share, 36);
        push_u16(&mut share, 0x001d);
        push_u16(&mut share, 32);
        share.extend_from_slice(random); // toute suite de 32 octets est une clé X25519 valide
        extension(&mut exts, 0x0033, &share);
    }
    push_u16(&mut body, exts.len() as u16);
    body.extend_from_slice(&exts);

    let mut handshake = vec![0x01, 0, 0, 0];
    let len = body.len() as u32;
    handshake[1..4].copy_from_slice(&len.to_be_bytes()[1..]);
    handshake.extend_from_slice(&body);

    // Comme OpenSSL, l'enregistrement annonce 1.0 pour rester lisible par les vieux serveurs (SSL 3.0 garde son numéro).
    let record_version = if version == 0x0300 { 0x0300 } else { 0x0301 };
    let mut record = vec![0x16];
    push_u16(&mut record, record_version);
    push_u16(&mut record, handshake.len() as u16);
    record.extend_from_slice(&handshake);
    record
}

/// Lit la réponse du serveur (début d'un enregistrement TLS).
pub fn parse_reply(data: &[u8]) -> Reply {
    parse_hello(data).unwrap_or_else(|| match data.first() {
        Some(0x15) if data.len() >= 7 => Reply::Alert(data[6]),
        _ => Reply::Other,
    })
}

fn parse_hello(data: &[u8]) -> Option<Reply> {
    if *data.first()? != 0x16 {
        return None;
    }
    let hs = data.get(5..)?;
    if *hs.first()? != 2 {
        return None;
    }
    let mut version = u16::from_be_bytes([*hs.get(4)?, *hs.get(5)?]);
    let session = usize::from(*hs.get(38)?);
    let mut at = 39 + session;
    let suite = u16::from_be_bytes([*hs.get(at)?, *hs.get(at + 1)?]);
    at += 3; // suite (2 octets) et méthode de compression (1 octet)
    if let (Some(&a), Some(&b)) = (hs.get(at), hs.get(at + 1)) {
        let end = (at + 2 + usize::from(u16::from_be_bytes([a, b]))).min(hs.len());
        let mut pos = at + 2;
        while pos + 4 <= end {
            let kind = u16::from_be_bytes([hs[pos], hs[pos + 1]]);
            let len = usize::from(u16::from_be_bytes([hs[pos + 2], hs[pos + 3]]));
            if kind == 0x002b && len == 2 && pos + 6 <= end {
                version = u16::from_be_bytes([hs[pos + 4], hs[pos + 5]]);
            }
            pos += 4 + len;
        }
    }
    Some(Reply::Hello { version, suite })
}

/// Envoie un ClientHello et lit la réponse. `Err` : connexion impossible ou aucune réponse avant le délai.
fn probe_once(address: SocketAddr, host: &str, version: u16, suites: &[u16], timeout: Duration) -> Result<Reply, String> {
    let mut random = [0u8; 32];
    getrandom::fill(&mut random).map_err(|e| e.to_string())?;
    let mut stream = TcpStream::connect_timeout(&address, timeout).map_err(|e| tf!("connexion impossible ({e})", "connection impossible ({e})"))?;
    stream.set_read_timeout(Some(timeout)).ok();
    stream.set_write_timeout(Some(timeout)).ok();
    stream.write_all(&client_hello(host, version, suites, &random)).map_err(|e| tf!("envoi impossible ({e})", "sending impossible ({e})"))?;
    let mut data = Vec::new();
    let mut buffer = [0u8; 4096];
    loop {
        match stream.read(&mut buffer) {
            Ok(0) => break,
            Ok(n) => data.extend_from_slice(&buffer[..n]),
            Err(e) if matches!(e.kind(), ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted | ErrorKind::BrokenPipe | ErrorKind::UnexpectedEof) => break,
            Err(e) if data.is_empty() => return Err(tf!("pas de réponse ({e})", "no answer ({e})")),
            Err(_) => break,
        }
        // Un enregistrement entier suffit (l'en-tête annonce sa longueur).
        if data.len() >= 5 && data.len() >= 5 + usize::from(u16::from_be_bytes([data[3], data[4]])) {
            break;
        }
    }
    Ok(parse_reply(&data))
}

/// Exécute `job(0..count)` sur `workers` fils d'exécution et rend les résultats dans l'ordre.
fn parallel<T: Send>(count: usize, workers: usize, job: impl Fn(usize) -> T + Sync) -> Vec<T> {
    let next = AtomicUsize::new(0);
    let results: Mutex<Vec<(usize, T)>> = Mutex::new(Vec::with_capacity(count));
    std::thread::scope(|scope| {
        for _ in 0..workers.min(count).max(1) {
            scope.spawn(|| loop {
                let index = next.fetch_add(1, Ordering::Relaxed);
                if index >= count {
                    break;
                }
                let value = job(index);
                results.lock().unwrap().push((index, value));
            });
        }
    });
    let mut all = results.into_inner().unwrap();
    all.sort_by_key(|(index, _)| *index);
    all.into_iter().map(|(_, value)| value).collect()
}

/// Résultat d'un essai : `Some(true)` accepté, `Some(false)` refusé, `None` indéterminé (pas de réponse).
pub type Verdict = Option<bool>;

/// Ce que le serveur accepte.
#[derive(Debug, Clone)]
pub struct Report {
    /// Un verdict par version de [`VERSIONS`].
    pub versions: Vec<(&'static str, Verdict)>,
    /// Suites acceptées, de la plus dangereuse à la plus solide.
    pub accepted: Vec<&'static Suite>,
    /// Nombre d'essais restés sans réponse (délai dépassé, connexion refusée en cours de route).
    pub unanswered: usize,
}

/// Teste les versions puis les suites de TLS 1.3 et 1.2 d'un serveur. `Err` si le serveur ne répond à aucun essai.
pub fn scan(host: &str, port: u16, timeout: Duration) -> Result<Report, String> {
    let address = (host, port).to_socket_addrs().map_err(|e| tf!("Adresse introuvable : {e}", "Address not found: {e}"))?.next().ok_or(tr("Adresse introuvable.", "Address not found."))?;
    let version_replies = parallel(VERSIONS.len(), 5, |i| probe_once(address, host, VERSIONS[i].0, probe_suites(VERSIONS[i].0), timeout));
    let mut unanswered = 0;
    let versions: Vec<(&'static str, Verdict)> = VERSIONS
        .iter()
        .zip(&version_replies)
        .map(|((code, name), reply)| {
            let verdict = match reply {
                Ok(Reply::Hello { version, .. }) => Some(version == code),
                Ok(_) => Some(false),
                Err(_) => {
                    unanswered += 1;
                    None
                }
            };
            (*name, verdict)
        })
        .collect();
    if version_replies.iter().all(Result::is_err) {
        let reason = version_replies.into_iter().find_map(Result::err).unwrap_or_default();
        return Err(tf!("Le serveur ne répond à aucun essai ({reason}).", "The server answers none of the attempts ({reason})."));
    }
    let accepts = |code: u16| VERSIONS.iter().zip(&versions).any(|((v, _), (_, ok))| *v == code && *ok == Some(true));
    let candidates: Vec<&'static Suite> = SUITES.iter().filter(|s| accepts(s.version)).collect();
    let replies = parallel(candidates.len(), 8, |i| probe_once(address, host, candidates[i].version, &[candidates[i].code], timeout));
    let mut accepted: Vec<&'static Suite> = Vec::new();
    for (suite, reply) in candidates.iter().zip(replies) {
        match reply {
            Ok(Reply::Hello { version, suite: chosen }) if version == suite.version && chosen == suite.code => accepted.push(suite),
            Ok(_) => {}
            Err(_) => unanswered += 1,
        }
    }
    accepted.sort_by_key(|s| std::cmp::Reverse(s.strength));
    Ok(Report { versions, accepted, unanswered })
}

impl Report {
    fn accepts(&self, name: &str) -> bool {
        self.versions.iter().any(|(n, ok)| *n == name && *ok == Some(true))
    }

    /// « Bonne », « À améliorer » ou « Mauvaise ».
    pub fn rating(&self) -> &'static str {
        let worst = self.accepted.first().map(|s| s.strength);
        if self.accepts("SSL 3.0") || worst == Some(Strength::Broken) {
            tr("Mauvaise", "Bad")
        } else if self.accepts("TLS 1.0") || self.accepts("TLS 1.1") || worst == Some(Strength::Weak) {
            tr("À améliorer", "To improve")
        } else {
            tr("Bonne", "Good")
        }
    }

    /// Lignes du récapitulatif et texte détaillé à ajouter au résultat.
    pub fn describe(&self) -> (Vec<(String, String)>, String) {
        let names = |wanted: &[&str]| -> Vec<&str> { self.versions.iter().filter(|(n, ok)| *ok == Some(true) && wanted.contains(n)).map(|(n, _)| *n).collect() };
        let mut modern = names(&["TLS 1.3", "TLS 1.2"]);
        modern.reverse(); // la plus récente d'abord
        let old = names(&["SSL 3.0", "TLS 1.0", "TLS 1.1"]);
        let count = |s: Strength| self.accepted.iter().filter(|x| x.strength == s).count();
        let mut parts = Vec::new();
        for (strength, plural) in [(Strength::Strong, tr("fortes", "strong")), (Strength::Fair, tr("correctes", "fair")), (Strength::Weak, tr("faibles", "weak")), (Strength::Broken, tr("dangereuses", "dangerous"))] {
            if count(strength) > 0 {
                parts.push(format!("{} {plural}", count(strength)));
            }
        }
        let mut rows = vec![
            (tr("Versions de TLS acceptées", "TLS versions accepted").to_string(), if modern.is_empty() { tr("aucune version moderne", "no modern version").to_string() } else { modern.join(", ") }),
            (tr("Versions abandonnées acceptées", "Deprecated versions accepted").to_string(), if old.is_empty() { tr("aucune", "none").to_string() } else { old.join(", ") }),
            (tr("Suites de chiffrement acceptées", "Cipher suites accepted").to_string(), if parts.is_empty() { tr("aucune", "none").to_string() } else { tf!("{} : {}", "{}: {}", self.accepted.len(), parts.join(", ")) }),
            (tr("Évaluation TLS", "TLS rating").to_string(), self.rating().to_string()),
        ];
        if self.unanswered > 0 {
            rows.push((tr("Essais sans réponse", "Attempts without answer").to_string(), tf!("{} (résultat à confirmer)", "{} (result to be confirmed)", self.unanswered)));
        }
        let mut text = String::from(tr("Test actif des versions et des suites : une version et une suite proposées à la fois, connexion refermée aussitôt.", "Active test of versions and suites: one version and one suite offered at a time, connection closed immediately."));
        if !self.accepted.is_empty() {
            text.push_str(tr("\n\nSuites acceptées (les plus risquées d'abord) :", "\n\nAccepted suites (riskiest first):"));
            for s in &self.accepted {
                let version = if s.version == 0x0304 { "TLS 1.3" } else { "TLS 1.2" };
                text.push_str(&tf!("\n- {} : {} ({version})", "\n- {}: {} ({version})", s.strength.label(), s.name));
            }
        }
        let mut advice = Vec::new();
        if self.accepts("SSL 3.0") {
            advice.push(tr("SSL 3.0 est cassé (attaque POODLE) : désactivez-le immédiatement.", "SSL 3.0 is broken (POODLE attack): disable it immediately."));
        }
        if self.accepts("TLS 1.0") || self.accepts("TLS 1.1") {
            advice.push(tr("TLS 1.0 et 1.1 sont abandonnés depuis 2021 (RFC 8996) : n'acceptez que TLS 1.2 et 1.3.", "TLS 1.0 and 1.1 have been deprecated since 2021 (RFC 8996): only accept TLS 1.2 and 1.3."));
        }
        if count(Strength::Broken) > 0 {
            advice.push(tr("Des suites dangereuses (RC4, NULL, EXPORT, DES ou anonymes) sont acceptées : retirez-les de la configuration.", "Dangerous suites (RC4, NULL, EXPORT, DES or anonymous) are accepted: remove them from the configuration."));
        }
        if self.accepted.iter().any(|s| s.name.contains("3DES")) {
            advice.push(tr("3DES est vulnérable à l'attaque SWEET32 : retirez-le.", "3DES is vulnerable to the SWEET32 attack: remove it."));
        }
        if self.accepted.iter().any(|s| s.strength == Strength::Weak && s.name.starts_with("RSA_")) {
            advice.push(tr("Les suites « RSA_… » n'offrent pas la confidentialité persistante : préférez ECDHE.", "The “RSA_…” suites do not offer forward secrecy: prefer ECDHE."));
        }
        if !self.accepts("TLS 1.3") && self.accepts("TLS 1.2") {
            advice.push(tr("TLS 1.3 n'est pas proposé : plus rapide et plus sûr, activez-le si votre serveur le permet.", "TLS 1.3 is not offered: faster and safer, enable it if your server allows it."));
        }
        if !advice.is_empty() {
            text.push_str(tr("\n\nConseils :", "\n\nAdvice:"));
            for line in advice {
                text.push_str(&format!("\n- {line}"));
            }
        }
        (rows, text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{CertificateParams, DnType, KeyPair};
    use rustls::pki_types::CertificateDer;
    use std::net::TcpListener;
    use std::sync::Arc;

    /// Serveur TLS réel (rustls : TLS 1.2 et 1.3 seulement), avec un certificat ECDSA auto-signé.
    fn real_server() -> u16 {
        let mut params = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        params.distinguished_name.push(DnType::CommonName, "localhost");
        let key = KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![CertificateDer::from(cert.der().to_vec())], rustls::pki_types::PrivateKeyDer::try_from(key.serialize_der()).unwrap())
            .unwrap();
        let config = Arc::new(config);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            while let Ok((mut stream, _)) = listener.accept() {
                let config = config.clone();
                std::thread::spawn(move || {
                    let mut conn = rustls::ServerConnection::new(config).unwrap();
                    while conn.is_handshaking() {
                        if conn.complete_io(&mut stream).is_err() {
                            break;
                        }
                    }
                });
            }
        });
        port
    }

    /// ServerHello à la main : `version` et `suite` choisies, avec ou sans extension `supported_versions`.
    fn server_hello(version: u16, suite: u16, tls13: bool) -> Vec<u8> {
        let mut hs = vec![2, 0, 0, 0];
        hs.extend_from_slice(&version.to_be_bytes());
        hs.extend_from_slice(&[7u8; 32]);
        hs.push(0);
        hs.extend_from_slice(&suite.to_be_bytes());
        hs.push(0);
        if tls13 {
            hs.extend_from_slice(&[0, 6, 0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]);
        }
        let len = (hs.len() - 4) as u32;
        hs[1..4].copy_from_slice(&len.to_be_bytes()[1..]);
        let mut record = vec![0x16, 0x03, 0x03];
        record.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        record.extend_from_slice(&hs);
        record
    }

    /// Serveur « de l'ancien temps » : accepte toute version jusqu'à TLS 1.2 et toute suite, en choisissant la première proposée.
    fn weak_server() -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            while let Ok((mut stream, _)) = listener.accept() {
                std::thread::spawn(move || {
                    let mut data = vec![0u8; 2048];
                    let n = stream.read(&mut data).unwrap_or(0);
                    if n < 48 {
                        return;
                    }
                    let version = u16::from_be_bytes([data[9], data[10]]);
                    let suite = u16::from_be_bytes([data[46], data[47]]);
                    let _ = stream.write_all(&server_hello(version, suite, false));
                });
            }
        });
        port
    }

    #[test]
    fn the_hello_is_well_formed() {
        let random = [9u8; 32];
        let hello = client_hello("exemple.org", 0x0303, &[0xc02f, 0x009c], &random);
        assert_eq!(&hello[..3], &[0x16, 0x03, 0x01]);
        assert_eq!(usize::from(u16::from_be_bytes([hello[3], hello[4]])), hello.len() - 5, "longueur de l'enregistrement");
        assert_eq!(hello[5], 1, "type ClientHello");
        let hs_len = (usize::from(hello[6]) << 16) | (usize::from(hello[7]) << 8) | usize::from(hello[8]);
        assert_eq!(hs_len, hello.len() - 9, "longueur du message");
        assert_eq!(&hello[9..11], &[0x03, 0x03], "version annoncée");
        assert_eq!(&hello[11..43], &random);
        assert_eq!(&hello[43..48], &[0, 0, 4, 0xc0, 0x2f], "pas de session, 2 suites");
        assert!(hello.windows(11).any(|w| w == b"exemple.org"), "SNI");
        assert!(!hello.windows(4).any(|w| w == [0x00, 0x2b, 0x00, 0x03]), "pas de supported_versions avant TLS 1.3");
    }

    #[test]
    fn an_ip_address_gets_no_sni_and_tls13_gets_its_extensions() {
        let hello = client_hello("127.0.0.1", 0x0304, &[0x1301], &[1u8; 32]);
        assert!(!hello.windows(9).any(|w| w == b"127.0.0.1"));
        assert_eq!(&hello[9..11], &[0x03, 0x03], "TLS 1.3 s'annonce 1.2 dans l'en-tête");
        assert!(hello.windows(7).any(|w| w == [0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04]), "supported_versions = 1.3");
        assert!(hello.windows(4).any(|w| w == [0x00, 0x33, 0x00, 0x26]), "key_share");
        let old = client_hello("", 0x0300, &[0x000a], &[1u8; 32]);
        assert_eq!(&old[..3], &[0x16, 0x03, 0x00]);
        assert_eq!(&old[9..11], &[0x03, 0x00]);
    }

    #[test]
    fn server_replies_are_read() {
        assert_eq!(parse_reply(&server_hello(0x0303, 0xc02f, false)), Reply::Hello { version: 0x0303, suite: 0xc02f });
        assert_eq!(parse_reply(&server_hello(0x0303, 0x1301, true)), Reply::Hello { version: 0x0304, suite: 0x1301 }, "TLS 1.3 se lit dans l'extension");
        assert_eq!(parse_reply(&[0x15, 3, 3, 0, 2, 2, 0x46]), Reply::Alert(0x46));
        assert_eq!(parse_reply(b"HTTP/1.1 400 Bad Request\r\n"), Reply::Other);
        assert_eq!(parse_reply(&[]), Reply::Other);
        let cut = server_hello(0x0303, 0xc02f, false);
        assert_eq!(parse_reply(&cut[..20]), Reply::Other, "réponse tronquée");
    }

    #[test]
    fn the_suite_table_is_consistent() {
        let mut codes: Vec<u16> = SUITES.iter().map(|s| s.code).collect();
        codes.sort_unstable();
        let total = codes.len();
        codes.dedup();
        assert_eq!(codes.len(), total, "une suite ne doit figurer qu'une fois");
        assert!(SUITES.iter().all(|s| !s.name.is_empty()));
        assert!(SUITES.iter().filter(|s| s.version == 0x0304).all(|s| s.code >> 8 == 0x13 && s.strength == Strength::Strong));
        assert!(SUITES.iter().filter(|s| s.name.contains("RC4") || s.name.contains("NULL") || s.name.contains("EXPORT") || s.name.contains("ANON")).all(|s| s.strength == Strength::Broken));
        assert!(Strength::Strong < Strength::Fair && Strength::Fair < Strength::Weak && Strength::Weak < Strength::Broken);
    }

    #[test]
    fn a_modern_server_is_rated_good() {
        let port = real_server();
        let report = scan("127.0.0.1", port, Duration::from_secs(5)).unwrap();
        let verdicts: Vec<(&str, Verdict)> = report.versions.clone();
        assert_eq!(
            verdicts,
            vec![("SSL 3.0", Some(false)), ("TLS 1.0", Some(false)), ("TLS 1.1", Some(false)), ("TLS 1.2", Some(true)), ("TLS 1.3", Some(true))]
        );
        let codes: Vec<u16> = report.accepted.iter().map(|s| s.code).collect();
        // Certificat ECDSA : seules les suites ECDSA de TLS 1.2 conviennent, et les trois suites de TLS 1.3.
        for expected in [0x1301, 0x1302, 0x1303, 0xc02b, 0xc02c, 0xcca9] {
            assert!(codes.contains(&expected), "{expected:04x} devrait être acceptée : {codes:04x?}");
        }
        assert!(report.accepted.iter().all(|s| s.strength == Strength::Strong), "{codes:04x?}");
        assert_eq!(report.rating(), "Bonne");
        assert_eq!(report.unanswered, 0);
        let (rows, text) = report.describe();
        assert_eq!(rows[0], ("Versions de TLS acceptées".to_string(), "TLS 1.3, TLS 1.2".to_string()));
        assert_eq!(rows[1].1, "aucune");
        assert_eq!(rows.last().unwrap(), &("Évaluation TLS".to_string(), "Bonne".to_string()));
        assert!(text.contains("- Fort : TLS_AES_128_GCM_SHA256 (TLS 1.3)"));
        assert!(!text.contains("Conseils"), "rien à signaler :\n{text}");
    }

    #[test]
    fn an_outdated_server_is_rated_bad_with_advice() {
        let port = weak_server();
        let report = scan("127.0.0.1", port, Duration::from_secs(5)).unwrap();
        let accepted_versions: Vec<&str> = report.versions.iter().filter(|(_, ok)| *ok == Some(true)).map(|(n, _)| *n).collect();
        assert_eq!(accepted_versions, vec!["SSL 3.0", "TLS 1.0", "TLS 1.1", "TLS 1.2"], "TLS 1.3 n'est pas compris par ce serveur");
        let tls12 = SUITES.iter().filter(|s| s.version == 0x0303).count();
        assert_eq!(report.accepted.len(), tls12, "il accepte toutes les suites TLS 1.2 proposées");
        assert_eq!(report.accepted[0].strength, Strength::Broken, "les plus risquées d'abord");
        assert_eq!(report.rating(), "Mauvaise");
        let (rows, text) = report.describe();
        assert_eq!(rows[1].1, "SSL 3.0, TLS 1.0, TLS 1.1");
        assert!(rows[2].1.contains("dangereuses") && rows[2].1.contains("faibles") && rows[2].1.contains("fortes"));
        for needle in ["POODLE", "RFC 8996", "RC4", "SWEET32", "confidentialité persistante", "TLS 1.3 n'est pas proposé"] {
            assert!(text.contains(needle), "« {needle} » manque :\n{text}");
        }
    }

    #[test]
    fn a_silent_server_gives_a_clear_error() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let _keep = std::thread::spawn(move || {
            let mut held = Vec::new();
            while let Ok((stream, _)) = listener.accept() {
                held.push(stream);
            }
        });
        let error = scan("127.0.0.1", port, Duration::from_millis(300)).unwrap_err();
        assert!(error.starts_with("Le serveur ne répond à aucun essai"), "{error}");
    }

    #[test]
    fn a_closed_port_gives_a_clear_error() {
        let port = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let error = scan("127.0.0.1", port, Duration::from_millis(500)).unwrap_err();
        assert!(error.contains("connexion impossible"), "{error}");
    }

    #[test]
    fn the_rating_follows_the_worst_finding() {
        let report = |versions: &[(&'static str, bool)], accepted: Vec<&'static Suite>| Report {
            versions: versions.iter().map(|(n, ok)| (*n, Some(*ok))).collect(),
            accepted,
            unanswered: 0,
        };
        let by_code = |code: u16| SUITES.iter().find(|s| s.code == code).unwrap();
        let modern = [("SSL 3.0", false), ("TLS 1.0", false), ("TLS 1.1", false), ("TLS 1.2", true), ("TLS 1.3", true)];
        assert_eq!(report(&modern, vec![by_code(0xc02f), by_code(0x009e)]).rating(), "Bonne", "Correct n'abaisse pas la note");
        assert_eq!(report(&modern, vec![by_code(0x002f), by_code(0xc02f)]).rating(), "À améliorer", "RSA statique");
        assert_eq!(report(&modern, vec![by_code(0x0005)]).rating(), "Mauvaise", "RC4");
        let with_tls10 = [("SSL 3.0", false), ("TLS 1.0", true), ("TLS 1.1", false), ("TLS 1.2", true), ("TLS 1.3", true)];
        assert_eq!(report(&with_tls10, vec![by_code(0xc02f)]).rating(), "À améliorer");
        let unanswered = Report { versions: vec![("TLS 1.2", None)], accepted: vec![], unanswered: 3 };
        let (rows, _) = unanswered.describe();
        assert!(rows.iter().any(|(l, v)| l == "Essais sans réponse" && v.starts_with('3')));
    }

    #[test]
    fn english_probe_report_has_english_rows_and_advice() {
        use multitool_core::i18n::{with_lang, Lang};
        let port = weak_server();
        let report = scan("127.0.0.1", port, Duration::from_secs(5)).unwrap();
        with_lang(Lang::En, || {
            assert_eq!(report.rating(), "Bad");
            let (rows, text) = report.describe();
            assert_eq!(rows[0].0, "TLS versions accepted");
            assert_eq!(rows[1].0, "Deprecated versions accepted");
            assert!(rows[2].1.contains("dangerous") && rows[2].1.contains("weak") && rows[2].1.contains("strong"), "{rows:?}");
            assert_eq!(rows.last().unwrap().0, "TLS rating");
            for needle in ["POODLE", "RFC 8996", "RC4", "SWEET32", "forward secrecy", "TLS 1.3 is not offered", "Advice:", "Accepted suites"] {
                assert!(text.contains(needle), "“{needle}” missing:\n{text}");
            }
            assert_eq!(Strength::Broken.label(), "Dangerous");
        });
    }
}
