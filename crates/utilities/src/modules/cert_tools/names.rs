//! Noms d'un certificat : noms de domaine (jokers compris) et adresses IP, lus dans un texte libre et vérifiés.

use std::net::IpAddr;

use multitool_core::i18n::tr;
use multitool_core::tf;

/// Nombre maximal de noms dans un certificat.
pub const MAX_NAMES: usize = 100;
/// Longueur maximale d'un nom commun (RFC 5280 : 64 caractères).
pub const MAX_COMMON_NAME: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Name {
    Dns(String),
    Ip(IpAddr),
}

impl Name {
    pub fn text(&self) -> String {
        match self {
            Name::Dns(d) => d.clone(),
            Name::Ip(ip) => ip.to_string(),
        }
    }
}

/// Noms séparés par des retours à la ligne, des virgules, des points-virgules ou des espaces ; doublons retirés.
/// Renvoie aussi les noms internationalisés qui ont été convertis en `xn--…` (pour le dire à l'utilisateur).
pub fn parse(text: &str) -> Result<(Vec<Name>, Vec<String>), String> {
    let mut names: Vec<Name> = Vec::new();
    let mut converted = Vec::new();
    for raw in text.split(|c: char| c.is_whitespace() || c == ',' || c == ';').filter(|t| !t.is_empty()) {
        let item = raw.trim_matches('"').trim_matches('\'');
        let name = match item.trim_start_matches('[').trim_end_matches(']').parse::<IpAddr>() {
            Ok(ip) => Name::Ip(ip),
            Err(_) => {
                let (dns, was_converted) = dns_name(item)?;
                if was_converted {
                    converted.push(format!("{item} → {dns}"));
                }
                Name::Dns(dns)
            }
        };
        if !names.contains(&name) {
            names.push(name);
        }
    }
    if names.len() > MAX_NAMES {
        return Err(tf!("{} noms : un certificat en porte {MAX_NAMES} au plus.", "{} names: a certificate holds {MAX_NAMES} at most.", names.len()));
    }
    Ok((names, converted))
}

/// Nom de domaine vérifié et mis en minuscules ; `*.` accepté au début. Le booléen dit si un nom non ASCII a été converti.
fn dns_name(item: &str) -> Result<(String, bool), String> {
    let bad = |why: String| Err(tf!("Nom « {item} » refusé : {why}", "Name “{item}” refused: {why}"));
    let trimmed = item.strip_suffix('.').unwrap_or(item);
    let (wildcard, rest) = match trimmed.strip_prefix("*.") {
        Some(rest) => (true, rest),
        None => (false, trimmed),
    };
    if rest.is_empty() {
        return bad(tr("nom vide.", "empty name.").into());
    }
    if rest.contains('*') {
        return bad(tr("le joker « * » n'est admis qu'au début, sous la forme « *.exemple.fr ».", "the wildcard “*” is only allowed at the start, as in “*.example.com”.").into());
    }
    let mut converted = false;
    let ascii = if rest.is_ascii() {
        rest.to_ascii_lowercase()
    } else {
        converted = true;
        match idna::domain_to_ascii(rest) {
            Ok(a) => a,
            Err(_) => return bad(tr("caractères non valides dans un nom de domaine.", "characters not valid in a domain name.").into()),
        }
    };
    let full_len = ascii.len() + if wildcard { 2 } else { 0 };
    if full_len > 253 {
        return bad(tr("plus de 253 caractères.", "more than 253 characters.").into());
    }
    for label in ascii.split('.') {
        if label.is_empty() || label.len() > 63 {
            return bad(tr("chaque partie séparée par des points doit faire de 1 à 63 caractères.", "each part between dots must be 1 to 63 characters long.").into());
        }
        if !label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
            return bad(tr("seuls les lettres, chiffres, tirets et soulignés sont admis.", "only letters, digits, hyphens and underscores are allowed.").into());
        }
        if label.starts_with('-') || label.ends_with('-') {
            return bad(tr("une partie ne peut ni commencer ni finir par un tiret.", "a part cannot start or end with a hyphen.").into());
        }
    }
    // « 999.1.1.1 » n'est pas un nom : sa dernière partie est numérique, ce qu'un domaine ne peut pas être.
    if ascii.rsplit('.').next().is_some_and(|last| last.bytes().all(|b| b.is_ascii_digit())) {
        return bad(tr("ni nom de domaine, ni adresse IP valide.", "neither a domain name nor a valid IP address.").into());
    }
    Ok((if wildcard { format!("*.{ascii}") } else { ascii }, converted))
}

/// Nom commun du certificat : le premier nom.
pub fn common_name(names: &[Name]) -> Result<String, String> {
    let first = names.first().map(Name::text).unwrap_or_default();
    if first.chars().count() > MAX_COMMON_NAME {
        return Err(tf!(
            "Le premier nom sert de nom commun et ne peut dépasser {MAX_COMMON_NAME} caractères : mettez un nom plus court en premier.",
            "The first name is used as the common name and cannot exceed {MAX_COMMON_NAME} characters: put a shorter name first."
        ));
    }
    Ok(first)
}

/// Noms de fichiers réservés par Windows, quelle que soit l'extension.
const RESERVED: [&str; 22] = ["con", "prn", "aux", "nul", "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8", "com9", "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9"];

/// Nom de fichier sûr (sans extension) pour un texte : lettres, chiffres, point, tiret et souligné ; le reste devient « _ ».
pub fn file_stem(text: &str) -> String {
    let text = text.trim().replacen("*.", "wildcard.", 1);
    let stem: String = text.chars().map(|c| if c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_' { c } else { '_' }).collect();
    let stem = stem.trim_matches(|c| c == '.' || c == '_').trim_start_matches('-').chars().take(80).collect::<String>();
    if stem.is_empty() {
        return tr("certificat", "certificate").to_string();
    }
    let first_part = stem.split('.').next().unwrap_or("").to_ascii_lowercase();
    if RESERVED.contains(&first_part.as_str()) {
        return format!("_{stem}");
    }
    stem
}
