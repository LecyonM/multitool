//! Réputation de l'empreinte d'un fichier auprès de CIRCL hashlookup (service public, sans clé ni compte).
//!
//! Seule l'empreinte SHA-256 est envoyée, jamais le fichier. La base recense surtout des fichiers **connus et courants** (listes de
//! référence comme la NSRL du NIST) : y figurer est plutôt bon signe ; ne pas y figurer ne veut rien dire (fichier récent, rare ou
//! à vous). Si le service signale le fichier comme malveillant, le constat est critique.

use std::time::Duration;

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
        429 => Reputation::Failed("trop de demandes au service, réessayez dans quelques minutes".into()),
        200 => {
            let Ok(value) = serde_json::from_str::<Value>(body) else { return Reputation::Failed("réponse illisible du service".into()) };
            if !value.is_object() {
                return Reputation::Failed("réponse inattendue du service".into());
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
        other => Reputation::Failed(format!("erreur du service (code {other})")),
    }
}

/// Interroge le service pour un SHA-256 (64 caractères hexadécimaux, sinon refusé avant tout envoi).
pub fn lookup(base: &str, sha256: &str) -> Reputation {
    if sha256.len() != 64 || !sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Reputation::Failed("empreinte SHA-256 invalide".into());
    }
    let config = ureq::Agent::config_builder()
        .user_agent("Multitool (réputation d'un fichier)")
        .http_status_as_error(false)
        .timeout_global(Some(Duration::from_secs(10)))
        .build();
    let url = format!("{}/lookup/sha256/{}", base.trim_end_matches('/'), sha256.to_ascii_lowercase());
    let mut response = match ureq::Agent::new_with_config(config).get(&url).header("Accept", "application/json").call() {
        Ok(response) => response,
        Err(ureq::Error::HostNotFound) => return Reputation::Failed("service introuvable (pas de connexion internet ?)".into()),
        Err(ureq::Error::Timeout(_)) => return Reputation::Failed("le service ne répond pas (délai dépassé)".into()),
        Err(other) => return Reputation::Failed(format!("requête impossible : {other}")),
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
        Reputation::Known { malicious: Some(list), .. } => format!("SIGNALÉ MALVEILLANT ({list})"),
        Reputation::Known { source, .. } if !source.is_empty() => format!("connu ({source})"),
        Reputation::Known { .. } => "connu".into(),
        Reputation::Unknown => "inconnu du service (ni bon ni mauvais signe)".into(),
        Reputation::Failed(why) => format!("indisponible : {why}"),
    }
}

/// Constat à ajouter à l'analyse.
pub fn finding(reputation: &Reputation) -> Finding {
    match reputation {
        Reputation::Known { malicious: Some(list), name, .. } => Finding::new(
            Level::Critical,
            "Fichier signalé comme malveillant (CIRCL hashlookup)",
            format!("L'empreinte de ce fichier{} figure dans une liste de fichiers malveillants du service CIRCL hashlookup : {list}.", if name.is_empty() { String::new() } else { format!(" (« {} »)", super::model::snippet(name)) }),
            "Ne l'ouvrez pas et supprimez-le ; vérifiez la machine avec un antivirus à jour si vous l'avez déjà lancé.",
        ),
        Reputation::Known { name, size, source, trust, .. } => {
            let mut detail = String::from("L'empreinte de ce fichier est connue de la base CIRCL hashlookup");
            if !source.is_empty() {
                detail.push_str(&format!(" (source : {})", super::model::snippet(source)));
            }
            detail.push('.');
            if !name.is_empty() {
                detail.push_str(&format!(" Nom connu : « {} ».", super::model::snippet(name)));
            }
            if !size.is_empty() {
                detail.push_str(&format!(" Taille connue : {size} octets."));
            }
            if let Some(trust) = trust {
                detail.push_str(&format!(" Indice de confiance du service : {trust:.0} sur 100."));
            }
            detail.push_str(" Un fichier connu est en général un fichier courant et légitime, mais ce n'est pas une garantie : cela ne dit pas que ce fichier est celui que vous croyez avoir téléchargé.");
            Finding::info("Fichier connu (CIRCL hashlookup)", detail)
        }
        Reputation::Unknown => Finding::info(
            "Fichier inconnu de CIRCL hashlookup",
            "Le service ne connaît pas l'empreinte de ce fichier. Ce n'est ni bon ni mauvais signe : un fichier récent, rare ou qui vous appartient n'y figure pas.",
        ),
        Reputation::Failed(why) => Finding::info("Réputation indisponible", format!("Le service CIRCL hashlookup n'a pas pu répondre : {why}. L'analyse locale n'en dépend pas.")),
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
