//! Préchargement HSTS : l'en-tête `Strict-Transport-Security` remplit-il les conditions de la liste intégrée aux
//! navigateurs, et le domaine y est-il inscrit (interrogation facultative de `hstspreload.org`) ?

use std::net::IpAddr;
use std::time::Duration;

use multitool_core::i18n::tr;
use multitool_core::tf;
use serde_json::Value;

use super::Level;

/// Service public qui tient la liste de préchargement de Chromium (utilisée aussi par Firefox, Safari et Edge).
pub const API: &str = "https://hstspreload.org/api/v2/status";

/// Durée minimale exigée par la liste de préchargement : un an.
pub const MIN_AGE: u64 = 31_536_000;

/// Directives de l'en-tête `Strict-Transport-Security` utiles au préchargement.
#[derive(Debug, PartialEq, Eq)]
pub struct Header {
    pub max_age: u64,
    pub include_subdomains: bool,
    pub preload: bool,
}

/// Lit les directives d'un en-tête HSTS (casse libre, `max-age` éventuellement entre guillemets).
pub fn parse_header(value: &str) -> Header {
    let mut header = Header { max_age: 0, include_subdomains: false, preload: false };
    for directive in value.split(';') {
        let directive = directive.trim();
        let lower = directive.to_ascii_lowercase();
        if lower == "includesubdomains" {
            header.include_subdomains = true;
        } else if lower == "preload" {
            header.preload = true;
        } else if let Some(age) = lower.strip_prefix("max-age=") {
            header.max_age = age.trim().trim_matches('"').parse().unwrap_or(0);
        }
    }
    header
}

impl Header {
    /// Conditions de la liste qui ne sont pas remplies, en français.
    pub fn missing(&self) -> Vec<&'static str> {
        let mut out = Vec::new();
        if self.max_age < MIN_AGE {
            out.push(tr("max-age d'au moins 31536000 (un an)", "max-age of at least 31536000 (one year)"));
        }
        if !self.include_subdomains {
            out.push("includeSubDomains");
        }
        if !self.preload {
            out.push("preload");
        }
        out
    }

    /// L'en-tête remplit toutes les conditions de la liste.
    pub fn ready(&self) -> bool {
        self.missing().is_empty()
    }
}

/// Phrase décrivant la conformité de l'en-tête, sans interroger personne.
pub fn header_note(header: &Header) -> String {
    if header.ready() {
        tr("L'en-tête remplit les conditions de la liste de préchargement (max-age d'au moins un an, includeSubDomains, preload).", "The header meets the conditions of the preload list (max-age of at least one year, includeSubDomains, preload).").into()
    } else {
        tf!(
            "Pas prêt pour la liste de préchargement : il manque {}. Facultatif, mais à ne demander que si tous les sous-domaines sont en HTTPS : un retrait de la liste prend des mois.", "Not ready for the preload list: {} missing. Optional, but only request it if all subdomains are on HTTPS: removal from the list takes months.",
            header.missing().join(", ")
        )
    }
}

/// État d'un domaine selon `hstspreload.org`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Status {
    Preloaded,
    Pending,
    Unknown,
    Rejected,
    Removed,
    Other(String),
}

impl Status {
    /// Libellé court pour le tableau.
    pub fn label(&self) -> String {
        match self {
            Status::Preloaded => tr("Inscrit (précharge dans les navigateurs)", "Registered (preloaded in browsers)").into(),
            Status::Pending => tr("Demande en attente", "Request pending").into(),
            Status::Unknown => tr("Non inscrit", "Not registered").into(),
            Status::Rejected => tr("Demande refusée", "Request rejected").into(),
            Status::Removed => tr("Retiré de la liste", "Removed from the list").into(),
            Status::Other(s) => tf!("Statut inconnu : {s}", "Unknown status: {s}"),
        }
    }
}

/// Lit la réponse de l'API (`{"name": "exemple.com", "status": "preloaded"}`) ; un statut inédit est conservé tel quel.
pub fn parse_status(json: &str) -> Result<Status, String> {
    let value: Value = serde_json::from_str(json).map_err(|_| tr("Réponse illisible de hstspreload.org.", "Unreadable answer from hstspreload.org.").to_string())?;
    let status = value.get("status").and_then(Value::as_str).ok_or_else(|| tr("Réponse inattendue de hstspreload.org (pas de statut).", "Unexpected answer from hstspreload.org (no status).").to_string())?;
    Ok(match status.to_ascii_lowercase().as_str() {
        "preloaded" => Status::Preloaded,
        "pending" => Status::Pending,
        "unknown" => Status::Unknown,
        "rejected" => Status::Rejected,
        "removed" => Status::Removed,
        other => Status::Other(other.to_string()),
    })
}

/// Nom d'hôte d'une adresse web (sans identifiants, port ni crochets IPv6), en minuscules.
pub fn host_of(url: &str) -> Option<String> {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let authority = rest.split(['/', '?', '#']).next()?;
    let authority = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let host = if let Some(inner) = authority.strip_prefix('[') {
        inner.split(']').next()?
    } else {
        authority.split(':').next()?
    };
    (!host.is_empty()).then(|| host.to_ascii_lowercase())
}

/// Domaine à chercher dans la liste : l'hôte sans `www.`. `None` pour une adresse IP ou un nom local, jamais inscriptibles.
pub fn domain_for(host: &str) -> Option<String> {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if host.parse::<IpAddr>().is_ok() || !host.contains('.') {
        return None;
    }
    if ["local", "localhost", "internal", "lan", "home", "test", "invalid", "example"].iter().any(|s| host.ends_with(&format!(".{s}"))) {
        return None;
    }
    Some(host.strip_prefix("www.").unwrap_or(&host).to_string())
}

/// Interroge le service (8 s au plus) ; `api` est l'adresse de l'API, remplaçable pour les essais.
pub fn fetch_status(api: &str, domain: &str) -> Result<Status, String> {
    let config = ureq::Agent::config_builder()
        .user_agent("Multitool (analyse d'en-têtes)")
        .timeout_global(Some(Duration::from_secs(8)))
        .build();
    let agent = ureq::Agent::new_with_config(config);
    let mut response = agent.get(api).query("domain", domain).call().map_err(|e| match e {
        ureq::Error::StatusCode(code) => tf!("hstspreload.org a répondu par une erreur HTTP {code}.", "hstspreload.org answered with HTTP error {code}."),
        ureq::Error::HostNotFound => tr("hstspreload.org est introuvable (pas de connexion ?).", "hstspreload.org cannot be found (no connection?).").into(),
        ureq::Error::Timeout(_) => tr("hstspreload.org ne répond pas (délai dépassé).", "hstspreload.org does not answer (timed out).").into(),
        other => tf!("Interrogation de hstspreload.org impossible : {other}", "Cannot query hstspreload.org: {other}"),
    })?;
    let body = response.body_mut().read_to_string().map_err(|e| tf!("Lecture de la réponse impossible : {e}", "Cannot read the answer: {e}"))?;
    parse_status(&body)
}

/// Niveau et conseil en croisant l'état de l'inscription et l'en-tête reçu (`None` : pas d'en-tête HSTS du tout).
pub fn advice(header: Option<&Header>, status: &Status) -> (Level, String) {
    let missing = match header {
        Some(h) => h.missing(),
        None => vec![tr("l'en-tête Strict-Transport-Security", "the Strict-Transport-Security header")],
    };
    let ready = missing.is_empty();
    match status {
        Status::Preloaded if ready => (Level::Good, tr("Inscrit dans la liste intégrée aux navigateurs, et l'en-tête reste conforme.", "Registered in the list built into browsers, and the header is still compliant.").into()),
        Status::Preloaded | Status::Pending => (
            Level::Warn,
            tf!("Inscrit ou en attente, mais l'en-tête ne remplit plus les conditions (il manque {}) : le domaine risque d'être retiré de la liste.", "Registered or pending, but the header no longer meets the conditions ({} missing): the domain may be removed from the list.", missing.join(", ")),
        ),
        Status::Unknown if ready => (
            Level::Info,
            tr("Non inscrit, mais l'en-tête est conforme : la demande peut se faire sur hstspreload.org (seulement si tous les sous-domaines sont en HTTPS, car le retrait est lent).", "Not registered, but the header is compliant: the request can be made on hstspreload.org (only if all subdomains are on HTTPS, because removal is slow).").into(),
        ),
        Status::Unknown => (Level::Info, tf!("Non inscrit. Pour pouvoir l'être, l'en-tête doit comporter : {}.", "Not registered. To be eligible, the header must contain: {}.", missing.join(", "))),
        Status::Rejected => (Level::Warn, tr("La demande a été refusée par hstspreload.org : corrigez les points signalés sur ce site, puis redemandez.", "The request was rejected by hstspreload.org: fix the points reported on that site, then ask again.").into()),
        Status::Removed => (Level::Info, tr("Le domaine a été retiré de la liste.", "The domain was removed from the list.").into()),
        Status::Other(s) => (Level::Info, tf!("Statut renvoyé par hstspreload.org non reconnu : « {s} ».", "Status returned by hstspreload.org not recognised: “{s}”.")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    /// Faux service : répond une fois, puis rend l'adresse de l'API et la requête reçue.
    fn fake_api(response: &'static str) -> (String, std::sync::mpsc::Receiver<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut buf = [0u8; 2048];
            let n = s.read(&mut buf).unwrap_or(0);
            let _ = tx.send(String::from_utf8_lossy(&buf[..n]).into_owned());
            s.write_all(response.as_bytes()).unwrap();
        });
        (format!("http://127.0.0.1:{port}/api/v2/status"), rx)
    }

    #[test]
    fn the_header_is_read_and_checked() {
        let ok = parse_header("max-age=63072000; includeSubDomains; preload");
        assert_eq!(ok, Header { max_age: 63_072_000, include_subdomains: true, preload: true });
        assert!(ok.ready() && ok.missing().is_empty());
        let casing = parse_header("Max-Age=\"31536000\" ; INCLUDESUBDOMAINS ;Preload");
        assert!(casing.ready(), "casse libre et guillemets : {casing:?}");
        let short = parse_header("max-age=31535999; includeSubDomains; preload");
        assert_eq!(short.missing(), vec!["max-age d'au moins 31536000 (un an)"]);
        let bare = parse_header("max-age=300");
        assert_eq!(bare.missing().len(), 3);
        assert_eq!(parse_header("").max_age, 0, "en-tête vide");
        assert!(!parse_header("max-age=31536000; includeSubDomains; preloaded").preload, "pas de correspondance partielle");
        assert!(header_note(&ok).contains("remplit les conditions"));
        assert!(header_note(&bare).contains("il manque max-age"));
    }

    #[test]
    fn statuses_are_parsed_and_unknown_values_kept() {
        assert_eq!(parse_status(r#"{"name":"exemple.com","status":"preloaded"}"#), Ok(Status::Preloaded));
        assert_eq!(parse_status(r#"{"status":"Pending"}"#), Ok(Status::Pending));
        assert_eq!(parse_status(r#"{"status":"unknown"}"#), Ok(Status::Unknown));
        assert_eq!(parse_status(r#"{"status":"rejected"}"#), Ok(Status::Rejected));
        assert_eq!(parse_status(r#"{"status":"removed"}"#), Ok(Status::Removed));
        assert_eq!(parse_status(r#"{"status":"nouveau"}"#), Ok(Status::Other("nouveau".into())));
        assert!(parse_status("<html>").unwrap_err().contains("illisible"));
        assert!(parse_status(r#"{"name":"x"}"#).unwrap_err().contains("pas de statut"));
        assert!(Status::Other("x".into()).label().contains("x"));
    }

    #[test]
    fn hosts_and_domains_are_extracted() {
        assert_eq!(host_of("https://Www.Exemple.com:8443/a?b#c").as_deref(), Some("www.exemple.com"));
        assert_eq!(host_of("http://user:pw@exemple.com/").as_deref(), Some("exemple.com"));
        assert_eq!(host_of("https://[::1]:443/x").as_deref(), Some("::1"));
        assert_eq!(host_of("exemple.org").as_deref(), Some("exemple.org"));
        assert_eq!(host_of("https:///"), None);
        assert_eq!(domain_for("www.exemple.com").as_deref(), Some("exemple.com"));
        assert_eq!(domain_for("Blog.Exemple.COM.").as_deref(), Some("blog.exemple.com"));
        for local in ["127.0.0.1", "::1", "localhost", "nas", "imprimante.local", "serveur.lan", "a.example", "10.0.0.1"] {
            assert_eq!(domain_for(local), None, "{local}");
        }
    }

    #[test]
    fn advice_crosses_the_registration_with_the_header() {
        let ready = parse_header("max-age=31536000; includeSubDomains; preload");
        let weak = parse_header("max-age=300");
        assert_eq!(advice(Some(&ready), &Status::Preloaded).0, Level::Good);
        let (level, text) = advice(Some(&weak), &Status::Preloaded);
        assert_eq!(level, Level::Warn);
        assert!(text.contains("retiré de la liste") && text.contains("includeSubDomains"), "{text}");
        assert_eq!(advice(None, &Status::Pending).0, Level::Warn);
        let (level, text) = advice(Some(&ready), &Status::Unknown);
        assert_eq!(level, Level::Info);
        assert!(text.contains("la demande peut se faire sur hstspreload.org"), "{text}");
        assert!(advice(Some(&weak), &Status::Unknown).1.contains("doit comporter"));
        assert_eq!(advice(Some(&ready), &Status::Rejected).0, Level::Warn);
        assert_eq!(advice(Some(&ready), &Status::Removed).0, Level::Info);
        assert!(advice(Some(&ready), &Status::Other("zz".into())).1.contains("zz"));
    }

    #[test]
    fn the_service_is_queried_with_the_domain() {
        let (api, request) = fake_api("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 43\r\nConnection: close\r\n\r\n{\"name\":\"exemple.com\",\"status\":\"preloaded\"}");
        assert_eq!(fetch_status(&api, "exemple.com"), Ok(Status::Preloaded));
        let request = request.recv().unwrap();
        assert!(request.starts_with("GET /api/v2/status?domain=exemple.com "), "{request}");
    }

    #[test]
    fn service_errors_are_readable() {
        let (api, _rx) = fake_api("HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        assert_eq!(fetch_status(&api, "exemple.com"), Err("hstspreload.org a répondu par une erreur HTTP 503.".to_string()));
        let (api, _rx) = fake_api("HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nnon-no");
        assert!(fetch_status(&api, "exemple.com").unwrap_err().contains("illisible"));
        let closed = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        assert!(fetch_status(&format!("http://127.0.0.1:{closed}/x"), "exemple.com").is_err());
    }
}
