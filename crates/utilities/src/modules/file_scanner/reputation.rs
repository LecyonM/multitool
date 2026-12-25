//! Réputation de l'empreinte d'un fichier auprès de CIRCL hashlookup (service public, sans clé ni compte).
//!
//! Seule l'empreinte SHA-256 est envoyée, jamais le fichier. La base recense surtout des fichiers **connus et courants** (listes de
//! référence comme la NSRL du NIST) : y figurer est plutôt bon signe ; ne pas y figurer ne veut rien dire (fichier récent, rare ou
//! à vous). Si le service signale le fichier comme malveillant, le constat est critique.

use std::time::Duration;

use multitool_core::i18n::tr;
use multitool_core::tf;
use serde_json::Value;

use super::model::{Finding, Level};

const SERVICE: &str = "https://hashlookup.circl.lu";

/// Ce que le service sait d'une empreinte.
#[derive(Debug, Clone, PartialEq)]
pub enum Reputation {
    Known { name: String, size: String, source: String, trust: Option<f64>, malicious: Option<String> },
    Unknown,
    Failed(String),
}

/// Lit la réponse du service à `GET /lookup/sha256/<empreinte>` : 200 = connue (JSON), 404 = inconnue.
pub fn parse(status: u16, body: &str) -> Reputation {
    match status {
        404 => Reputation::Unknown,
        429 => Reputation::Failed(tr("trop de demandes au service, réessayez dans quelques minutes", "too many requests to the service, try again in a few minutes").into()),
        200 => {
            let Ok(value) = serde_json::from_str::<Value>(body) else { return Reputation::Failed(tr("réponse illisible du service", "unreadable response from the service").into()) };
            if !value.is_object() {
                return Reputation::Failed(tr("réponse inattendue du service", "unexpected response from the service").into());
            }
            let text = |key: &str| match value.get(key) {
                Some(Value::String(s)) => s.trim().to_string(),
                Some(Value::Number(n)) => n.to_string(),
                _ => String::new(),
            };
            let malicious = Some(text("KnownMalicious")).filter(|m| !m.is_empty());
            Reputation::Known {
                name: text("FileName"),
                size: text("FileSize"),
                source: text("source"),
                trust: value.get("hashlookup:trust").and_then(Value::as_f64),
                malicious,
            }
        }
        other => Reputation::Failed(tf!("erreur du service (code {other})", "service error (code {other})")),
    }
}

/// Interroge le service pour un SHA-256 (64 caractères hexadécimaux, sinon refusé avant tout envoi).
pub fn lookup(base: &str, sha256: &str) -> Reputation {
    if sha256.len() != 64 || !sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Reputation::Failed(tr("empreinte SHA-256 invalide", "invalid SHA-256 fingerprint").into());
    }
    let config = ureq::Agent::config_builder()
        .user_agent("Multitool (réputation d'un fichier)")
        .http_status_as_error(false)
        .timeout_global(Some(Duration::from_secs(10)))
        .build();
    let url = format!("{}/lookup/sha256/{}", base.trim_end_matches('/'), sha256.to_ascii_lowercase());
    let mut response = match ureq::Agent::new_with_config(config).get(&url).header("Accept", "application/json").call() {
        Ok(response) => response,
        Err(ureq::Error::HostNotFound) => return Reputation::Failed(tr("service introuvable (pas de connexion internet ?)", "service not found (no internet connection?)").into()),
        Err(ureq::Error::Timeout(_)) => return Reputation::Failed(tr("le service ne répond pas (délai dépassé)", "the service is not responding (timed out)").into()),
        Err(other) => return Reputation::Failed(tf!("requête impossible : {other}", "request impossible: {other}")),
    };
    let status = response.status().as_u16();
    let body = response.body_mut().read_to_string().unwrap_or_default();
    parse(status, &body)
}

/// Adresse du service (`MULTITOOL_HASHLOOKUP_URL` la remplace pour les essais).
pub fn service() -> String {
    std::env::var("MULTITOOL_HASHLOOKUP_URL").unwrap_or_else(|_| SERVICE.to_string())
}

/// Phrase du résumé.
pub fn summary(reputation: &Reputation) -> String {
    match reputation {
        Reputation::Known { malicious: Some(list), .. } => tf!("SIGNALÉ MALVEILLANT ({list})", "FLAGGED AS MALICIOUS ({list})"),
        Reputation::Known { source, .. } if !source.is_empty() => tf!("connu ({source})", "known ({source})"),
        Reputation::Known { .. } => tr("connu", "known").into(),
        Reputation::Unknown => tr("inconnu du service (ni bon ni mauvais signe)", "unknown to the service (neither a good nor a bad sign)").into(),
        Reputation::Failed(why) => tf!("indisponible : {why}", "unavailable: {why}"),
    }
}

/// Constat à ajouter à l'analyse.
pub fn finding(reputation: &Reputation) -> Finding {
    match reputation {
        Reputation::Known { malicious: Some(list), name, .. } => Finding::new(
            Level::Critical,
            tr("Fichier signalé comme malveillant (CIRCL hashlookup)", "File flagged as malicious (CIRCL hashlookup)"),
            tf!("L'empreinte de ce fichier{} figure dans une liste de fichiers malveillants du service CIRCL hashlookup : {list}.", "The fingerprint of this file{} appears in a list of malicious files of the CIRCL hashlookup service: {list}.", if name.is_empty() { String::new() } else { format!(" (« {} »)", super::model::snippet(name)) }),
            tr("Ne l'ouvrez pas et supprimez-le ; vérifiez la machine avec un antivirus à jour si vous l'avez déjà lancé.", "Do not open it and delete it; check the machine with an up-to-date antivirus if you have already run it."),
        ),
        Reputation::Known { name, size, source, trust, .. } => {
            let mut detail = String::from(tr("L'empreinte de ce fichier est connue de la base CIRCL hashlookup", "The fingerprint of this file is known to the CIRCL hashlookup database"));
            if !source.is_empty() {
                detail.push_str(&tf!(" (source : {})", " (source: {})", super::model::snippet(source)));
            }
            detail.push('.');
            if !name.is_empty() {
                detail.push_str(&tf!(" Nom connu : « {} ».", " Known name: “{}”.", super::model::snippet(name)));
            }
            if !size.is_empty() {
                detail.push_str(&tf!(" Taille connue : {size} octets.", " Known size: {size} bytes."));
            }
            if let Some(trust) = trust {
                detail.push_str(&tf!(" Indice de confiance du service : {trust:.0} sur 100.", " Service trust score: {trust:.0} out of 100."));
            }
            detail.push_str(tr(" Un fichier connu est en général un fichier courant et légitime, mais ce n'est pas une garantie : cela ne dit pas que ce fichier est celui que vous croyez avoir téléchargé.", " A known file is usually a common, legitimate file, but this is no guarantee: it does not say that this file is the one you think you downloaded."));
            Finding::info(tr("Fichier connu (CIRCL hashlookup)", "Known file (CIRCL hashlookup)"), detail)
        }
        Reputation::Unknown => Finding::info(
            tr("Fichier inconnu de CIRCL hashlookup", "File unknown to CIRCL hashlookup"),
            tr("Le service ne connaît pas l'empreinte de ce fichier. Ce n'est ni bon ni mauvais signe : un fichier récent, rare ou qui vous appartient n'y figure pas.", "The service does not know the fingerprint of this file. This is neither a good nor a bad sign: a recent or rare file, or one of your own, will not be listed."),
        ),
        Reputation::Failed(why) => Finding::info(tr("Réputation indisponible", "Reputation unavailable"), tf!("Le service CIRCL hashlookup n'a pas pu répondre : {why}. L'analyse locale n'en dépend pas.", "The CIRCL hashlookup service could not answer: {why}. The local analysis does not depend on it.")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    const KNOWN: &str = r#"{"CRC32":"1A2B3C4D","FileName":"notepad.exe","FileSize":"193536","MD5":"X","SHA-1":"Y","SHA-256":"Z","hashlookup:trust":95,"source":"NSRL"}"#;

    #[test]
    fn answers_are_read_for_known_unknown_and_malicious_files() {
        match parse(200, KNOWN) {
            Reputation::Known { name, size, source, trust, malicious } => {
                assert_eq!((name.as_str(), size.as_str(), source.as_str(), trust, malicious), ("notepad.exe", "193536", "NSRL", Some(95.0), None));
            }
            other => panic!("{other:?}"),
        }
        let numeric = parse(200, r#"{"FileSize":42,"KnownMalicious":"Emotet (liste X)"}"#);
        assert!(matches!(&numeric, Reputation::Known { size, malicious: Some(m), .. } if size == "42" && m.contains("Emotet")), "{numeric:?}");
        assert_eq!(parse(404, r#"{"message":"Non existing SHA-256"}"#), Reputation::Unknown);
        assert!(matches!(parse(429, ""), Reputation::Failed(m) if m.contains("trop de demandes")));
        assert!(matches!(parse(500, ""), Reputation::Failed(m) if m.contains("500")));
        assert!(matches!(parse(200, "<html>"), Reputation::Failed(m) if m.contains("illisible")));
        assert!(matches!(parse(200, "[1]"), Reputation::Failed(m) if m.contains("inattendue")));
        // Une valeur vide pour « KnownMalicious » n'est pas un signalement.
        assert!(matches!(parse(200, r#"{"KnownMalicious":""}"#), Reputation::Known { malicious: None, .. }));
    }

    #[test]
    fn findings_never_call_a_file_safe_and_flag_malicious_ones_as_critical() {
        let known = finding(&parse(200, KNOWN));
        assert_eq!(known.level, Level::Info);
        assert!(known.detail.contains("source : NSRL") && known.detail.contains("notepad.exe") && known.detail.contains("95 sur 100") && known.detail.contains("pas une garantie"), "{}", known.detail);
        assert_eq!(finding(&Reputation::Unknown).level, Level::Info);
        assert!(finding(&Reputation::Unknown).detail.contains("ni bon ni mauvais signe"));
        let bad = finding(&parse(200, r#"{"FileName":"x.exe","KnownMalicious":"liste Y"}"#));
        assert_eq!(bad.level, Level::Critical);
        assert!(bad.detail.contains("liste Y") && bad.detail.contains("x.exe"));
        assert!(finding(&Reputation::Failed("délai".into())).detail.contains("délai"));
        assert_eq!(summary(&parse(200, KNOWN)), "connu (NSRL)");
        assert!(summary(&parse(200, r#"{"KnownMalicious":"L"}"#)).starts_with("SIGNALÉ MALVEILLANT"));
        assert!(summary(&Reputation::Unknown).starts_with("inconnu"));
    }

    fn fake(status: &'static str, body: &'static str) -> (String, std::thread::JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buffer = [0u8; 2048];
            let n = stream.read(&mut buffer).unwrap();
            let _ = write!(stream, "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
            String::from_utf8_lossy(&buffer[..n]).into_owned()
        });
        (base, handle)
    }

    #[test]
    fn only_the_sha256_goes_out_and_bad_hashes_are_refused_before_any_request() {
        let hash = "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD";
        let (base, handle) = fake("200 OK", KNOWN);
        assert!(matches!(lookup(&base, hash), Reputation::Known { .. }));
        let request = handle.join().unwrap();
        assert!(request.starts_with("GET /lookup/sha256/ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad "), "{request}");
        let (base, handle) = fake("404 Not Found", r#"{"message":"Non existing SHA-256"}"#);
        assert_eq!(lookup(&base, hash), Reputation::Unknown);
        handle.join().unwrap();
        assert!(matches!(lookup("http://127.0.0.1:1", "abc"), Reputation::Failed(m) if m.contains("invalide")));
        assert!(matches!(lookup("http://127.0.0.1:1", &"g".repeat(64)), Reputation::Failed(m) if m.contains("invalide")));
        assert!(matches!(lookup("http://127.0.0.1:1", hash), Reputation::Failed(_)));
    }
}
