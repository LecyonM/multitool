//! « Boîte à outils d'encodage » : empreintes d'un texte, Base64, hexadécimal, encodage d'URL, lecture d'un jeton JWT,
//! empreinte d'une clé SSH publique, conversion d'une date Unix, fuseaux horaires, mots de passe aléatoires et force d'un mot de passe. Tout se calcule
//! sur la machine, rien n'est envoyé.

mod jwt_keys;
mod password;
mod timezones;
#[cfg(test)]
mod test_vectors;

use crate::util::hex;
use multitool_core::i18n::tr;
use multitool_core::tf;
use md5::Md5;
use multitool_core::{Field, Input, Output, Utility, UtilityError, UtilityInfo};
use serde_json::Value;
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha512};

pub fn register(registry: &mut multitool_core::Registry) {
    registry.register(Box::new(EncodingToolbox));
}

pub struct EncodingToolbox;

fn actions() -> [(&'static str, &'static str); 15] {
    [
    ("hash", tr("Empreintes du texte (SHA-256, SHA-512, SHA-1, MD5)", "Text hashes (SHA-256, SHA-512, SHA-1, MD5)")),
    ("b64_encode", tr("Base64 : encoder", "Base64: encode")),
    ("b64_decode", tr("Base64 : décoder", "Base64: decode")),
    ("hex_encode", tr("Hexadécimal : encoder", "Hexadecimal: encode")),
    ("hex_decode", tr("Hexadécimal : décoder", "Hexadecimal: decode")),
    ("url_encode", tr("URL : encoder (%xx)", "URL: encode (%xx)")),
    ("url_decode", tr("URL : décoder", "URL: decode")),
    ("jwt", tr("Jeton JWT : lire le contenu (signature vérifiée avec un secret HS256 ou une clé publique PEM)", "JWT token: read the content (signature checked with an HS256 secret or a PEM public key)")),
    ("uuid", tr("Générer des identifiants UUID v4 (nombre dans « Texte »)", "Generate UUID v4 identifiers (count in “Text to process”)")),
    ("crc", tr("Sommes de contrôle CRC-32 et Adler-32 du texte", "CRC-32 and Adler-32 checksums of the text")),
    ("ssh", tr("Clé SSH publique : empreintes SHA-256 et MD5", "SSH public key: SHA-256 and MD5 fingerprints")),
    ("time", tr("Date Unix ↔ date lisible", "Unix date ↔ readable date")),
    ("password", tr("Mots de passe aléatoires (« Texte » : longueur et nombre, ex. « 20 5 » ; ajoutez « simple » ou « lisible »)", "Random passwords (“Text to process”: length and count, e.g. “20 5”; add “simple” or “readable”)")),
    ("strength", tr("Force d'un mot de passe (à saisir dans le champ masqué)", "Password strength (to enter in the hidden field)")),
    ("timezone", tr("Fuseaux horaires (« 2026-12-25 14:30 Paris → Tokyo New York » ; vide = maintenant)", "Time zones (“2026-12-25 14:30 Paris → Tokyo New York”; empty = now)")),
    ]
}

impl Utility for EncodingToolbox {
    fn info(&self) -> UtilityInfo {
        UtilityInfo::new(
            "encoding_toolbox",
            tr("Boîte à outils d'encodage", "Encoding toolbox"),
            tr("Empreintes, Base64, hexadécimal, encodage d'URL, jetons JWT (lecture et signature), empreinte d'une clé SSH, dates Unix, fuseaux horaires, mots de passe aléatoires et force d'un mot de passe. Calculé sur cette machine.", "Fingerprints, Base64, hexadecimal, URL encoding, JWT tokens (reading and signing), SSH key fingerprint, Unix dates, time zones, random passwords and password strength. Computed on this machine."),
            "Réseau",
        ).order(170)
    }

    fn fields(&self) -> Vec<Field> {
        vec![
            Field::select("action", tr("Opération", "Operation"), &actions()),
            Field::textarea("text", tr("Texte à traiter", "Text to process")),
            Field::textarea("secret", tr("Secret HMAC ou clé publique PEM (pour vérifier la signature d'un jeton JWT)", "HMAC secret or PEM public key (to verify a JWT token's signature)")).optional(),
            Field::secret("password", tr("Mot de passe à évaluer (opération « Force d'un mot de passe »)", "Password to evaluate (“Password strength” operation)")).optional(),
        ]
    }

    fn run(&self, input: &Input) -> Result<Output, UtilityError> {
        let text = input.string("text");
        let action = input.string("action");
        let bad = UtilityError::InvalidInput;
        if text.trim().is_empty() && !matches!(action.as_str(), "time" | "uuid" | "password" | "strength" | "timezone") {
            return Err(bad(tr("Saisissez le texte à traiter.", "Enter the text to process.").into()));
        }
        match action.as_str() {
            "hash" => Ok(hashes(text.as_bytes())),
            "b64_encode" => Ok(Output::text(b64_encode(text.as_bytes(), false))),
            "b64_decode" => {
                let bytes = b64_decode(&text).map_err(bad)?;
                Ok(show_bytes(&bytes))
            }
            "hex_encode" => Ok(Output::text(hex(text.as_bytes()))),
            "hex_decode" => Ok(show_bytes(&unhex(&text).map_err(bad)?)),
            "url_encode" => Ok(Output::text(url_encode(&text))),
            "url_decode" => Ok(Output::text(url_decode(&text).map_err(bad)?)),
            "jwt" => jwt(&text, input.string("secret").as_str()).map_err(bad),
            "uuid" => uuids(text.trim().parse::<usize>().unwrap_or(5)).map_err(bad),
            "crc" => Ok(Output::table(vec![
                ("CRC-32".to_string(), format!("{:08x}", crc32(text.as_bytes()))),
                ("Adler-32".to_string(), format!("{:08x}", adler32(text.as_bytes()))),
                (tr("Taille", "Size").to_string(), tf!("{} octets", "{} bytes", text.len())),
            ])),
            "ssh" => ssh_fingerprint(&text).map_err(bad),
            "time" => time_tool(&text).map_err(bad),
            "timezone" => timezones::parse(&text, jiff::Timestamp::now()).map(|request| timezones::output(&request)).map_err(bad),
            "password" => password::parse_request(&text).and_then(|request| password::generation_output(&request)).map_err(bad),
            "strength" => {
                let candidate = input.string("password");
                if candidate.is_empty() {
                    return Err(bad(tr("Saisissez le mot de passe dans le champ masqué « Mot de passe à évaluer ».", "Enter the password in the hidden “Password to evaluate” field.").into()));
                }
                Ok(password::estimate_output(&candidate))
            }
            other => Err(bad(tf!("Opération inconnue : {other}", "Unknown operation: {other}"))),
        }
    }
}

fn show_bytes(bytes: &[u8]) -> Output {
    match std::str::from_utf8(bytes) {
        Ok(s) => Output::text(s.to_string()),
        Err(_) => Output::table(vec![
            (tr("Contenu", "Content"), tr("données binaires (pas du texte)", "binary data (not text)").to_string()),
            (tr("Taille", "Size"), tf!("{} octets", "{} bytes", bytes.len())),
            (tr("Hexadécimal", "Hexadecimal"), hex(bytes)),
        ]),
    }
}

pub fn unhex(text: &str) -> Result<Vec<u8>, String> {
    let digits: String = text.chars().filter(|c| !c.is_whitespace() && *c != ':').collect();
    let digits = digits.strip_prefix("0x").unwrap_or(&digits).to_string();
    if !digits.len().is_multiple_of(2) || !digits.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(tr("Texte hexadécimal invalide (nombre pair de chiffres 0-9 et a-f attendu).", "Invalid hexadecimal text (an even number of digits 0-9 and a-f expected).").into());
    }
    Ok((0..digits.len()).step_by(2).map(|i| u8::from_str_radix(&digits[i..i + 2], 16).unwrap_or(0)).collect())
}

pub fn hashes(data: &[u8]) -> Output {
    Output::table(vec![
        ("SHA-256", hex(&Sha256::digest(data))),
        ("SHA-512", hex(&Sha512::digest(data))),
        ("SHA-1", hex(&Sha1::digest(data))),
        ("MD5", hex(&Md5::digest(data))),
        ("CRC-32", format!("{:08x}", crc32(data))),
        (tr("Taille", "Size"), tf!("{} octets", "{} bytes", data.len())),
    ])
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn b64_encode(data: &[u8], url_safe_no_pad: bool) -> String {
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let n = (u32::from(chunk[0]) << 16) | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8) | u32::from(*chunk.get(2).unwrap_or(&0));
        for i in 0..4 {
            if i <= chunk.len() {
                let c = B64[((n >> (18 - 6 * i)) & 63) as usize] as char;
                out.push(match (url_safe_no_pad, c) {
                    (true, '+') => '-',
                    (true, '/') => '_',
                    _ => c,
                });
            } else if !url_safe_no_pad {
                out.push('=');
            }
        }
    }
    out
}

/// Accepte Base64 classique et « URL-safe », avec ou sans `=`, espaces et retours à la ligne ignorés.
pub fn b64_decode(text: &str) -> Result<Vec<u8>, String> {
    let mut bits = 0u32;
    let mut count = 0;
    let mut out = Vec::new();
    for c in text.chars().filter(|c| !c.is_whitespace()) {
        if c == '=' {
            break;
        }
        let v = match c {
            'A'..='Z' => c as u32 - 'A' as u32,
            'a'..='z' => c as u32 - 'a' as u32 + 26,
            '0'..='9' => c as u32 - '0' as u32 + 52,
            '+' | '-' => 62,
            '/' | '_' => 63,
            _ => return Err(tf!("Caractère « {c} » interdit en Base64.", "Character “{c}” not allowed in Base64.")),
        };
        bits = (bits << 6) | v;
        count += 6;
        if count >= 8 {
            count -= 8;
            out.push((bits >> count) as u8);
            bits &= (1 << count) - 1;
        }
    }
    let used = text.chars().filter(|c| !c.is_whitespace() && *c != '=').count();
    if used % 4 == 1 {
        return Err(tr("Base64 incomplet (longueur impossible).", "Incomplete Base64 (impossible length).").into());
    }
    Ok(out)
}

pub fn url_encode(text: &str) -> String {
    let mut out = String::new();
    for b in text.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

pub fn url_decode(text: &str) -> Result<String, String> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' => {
                let h = text.get(i + 1..i + 3).ok_or(tr("Séquence « % » incomplète.", "Incomplete “%” sequence."))?;
                out.push(u8::from_str_radix(h, 16).map_err(|_| tf!("Séquence « %{h} » invalide.", "Invalid “%{h}” sequence."))?);
                i += 3;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out).map_err(|_| tr("Le résultat n'est pas du texte UTF-8 valide.", "The result is not valid UTF-8 text.").into())
}

// ---------- dates ----------

/// (année, mois, jour) à partir du nombre de jours depuis le 1er janvier 1970 (calendrier grégorien).
pub fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

pub fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) as i64 + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

pub fn utc_text(secs: i64) -> String {
    let (y, m, d) = civil_from_days(secs.div_euclid(86_400));
    let t = secs.rem_euclid(86_400);
    tf!("{d:02}/{m:02}/{y} {:02}:{:02}:{:02} UTC", "{y}-{m:02}-{d:02} {:02}:{:02}:{:02} UTC", t / 3600, t % 3600 / 60, t % 60)
}

fn time_tool(text: &str) -> Result<Output, String> {
    let text = text.trim();
    if text.is_empty() {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_err(|e| e.to_string())?.as_secs() as i64;
        return Ok(Output::table(vec![(tr("Maintenant (Unix)", "Now (Unix)"), now.to_string()), (tr("Date", "Date"), utc_text(now))]));
    }
    if let Ok(n) = text.parse::<i64>() {
        let (secs, unit) = if n.abs() >= 100_000_000_000 { (n / 1000, tr("millisecondes", "milliseconds")) } else { (n, tr("secondes", "seconds")) };
        return Ok(Output::table(vec![(tr("Interprété comme", "Interpreted as"), unit.to_string()), (tr("Date", "Date"), utc_text(secs)), (tr("En secondes", "In seconds"), secs.to_string())]));
    }
    // AAAA-MM-JJ[ T]HH:MM[:SS] ou JJ/MM/AAAA [HH:MM[:SS]], en UTC
    let norm = text.replace('T', " ");
    let (date, time) = norm.split_once(' ').unwrap_or((norm.as_str(), "00:00:00"));
    let parts: Vec<&str> = if date.contains('/') { date.split('/').rev().collect() } else { date.split('-').collect() };
    let nums: Vec<i64> = parts.iter().filter_map(|p| p.parse().ok()).collect();
    let t: Vec<i64> = time.trim_end_matches('Z').split(':').filter_map(|p| p.parse().ok()).collect();
    if nums.len() != 3 || t.is_empty() || t.len() > 3 || !(1..=12).contains(&nums[1]) || !(1..=31).contains(&nums[2]) {
        return Err(tr("Saisissez un nombre (date Unix) ou une date : 2026-12-07 05:38:00 ou 07/12/2026 05:38 (heure UTC).", "Enter a number (Unix date) or a date: 2026-12-07 05:38:00 or 07/12/2026 05:38 (day/month/year; UTC time).").into());
    }
    let secs = days_from_civil(nums[0], nums[1] as u32, nums[2] as u32) * 86_400 + t[0] * 3600 + t.get(1).unwrap_or(&0) * 60 + t.get(2).unwrap_or(&0);
    Ok(Output::table(vec![(tr("Date (UTC)", "Date (UTC)"), utc_text(secs)), (tr("Date Unix (secondes)", "Unix date (seconds)"), secs.to_string()), (tr("Date Unix (millisecondes)", "Unix date (milliseconds)"), (secs * 1000).to_string())]))
}

// ---------- JWT ----------

/// CRC-32 (IEEE 802.3, celui de ZIP, PNG et Ethernet).
pub fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for byte in data {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            crc = if crc & 1 != 0 { (crc >> 1) ^ 0xEDB8_8320 } else { crc >> 1 };
        }
    }
    !crc
}

pub fn adler32(data: &[u8]) -> u32 {
    let (mut a, mut b) = (1u32, 0u32);
    for byte in data {
        a = (a + u32::from(*byte)) % 65_521;
        b = (b + a) % 65_521;
    }
    (b << 16) | a
}

/// HMAC-SHA256 (RFC 2104).
pub fn hmac_sha256(key: &[u8], message: &[u8]) -> Vec<u8> {
    let mut block = [0u8; 64];
    if key.len() > 64 {
        block[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let pad = |byte: u8| block.iter().map(|b| b ^ byte).collect::<Vec<u8>>();
    let mut inner = Sha256::new();
    inner.update(pad(0x36));
    inner.update(message);
    let mut outer = Sha256::new();
    outer.update(pad(0x5c));
    outer.update(inner.finalize());
    outer.finalize().to_vec()
}

/// Génère `count` (1 à 50) identifiants UUID version 4.
pub fn uuids(count: usize) -> Result<Output, String> {
    if !(1..=50).contains(&count) {
        return Err(tr("Indiquez un nombre d'identifiants entre 1 et 50 dans le champ « Texte » (vide = 5).", "Enter a number of identifiers between 1 and 50 in the “Text to process” field (empty = 5).").into());
    }
    let mut lines = Vec::new();
    for _ in 0..count {
        let mut bytes = [0u8; 16];
        getrandom::fill(&mut bytes).map_err(|e| tf!("Pas de source aléatoire : {e}", "No random source: {e}"))?;
        bytes[6] = (bytes[6] & 0x0f) | 0x40;
        bytes[8] = (bytes[8] & 0x3f) | 0x80;
        let h = hex(&bytes);
        lines.push(format!("{}-{}-{}-{}-{}", &h[..8], &h[8..12], &h[12..16], &h[16..20], &h[20..]));
    }
    Ok(Output::text(lines.join("\n")))
}

fn jwt(text: &str, secret: &str) -> Result<Output, String> {
    let token = text.trim().trim_start_matches("Bearer ").trim();
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return Err(tr("Un jeton JWT a trois parties séparées par des points (en-tête.contenu.signature).", "A JWT token has three parts separated by dots (header.payload.signature).").into());
    }
    let json = |p: &str, what: &str| -> Result<Value, String> {
        let bytes = b64_decode(p).map_err(|e| tf!("{what} illisible : {e}", "{what} unreadable: {e}"))?;
        serde_json::from_slice(&bytes).map_err(|_| tf!("{what} : ce n'est pas du JSON.", "{what}: this is not JSON."))
    };
    let header = json(parts[0], tr("En-tête", "Header"))?;
    let payload = json(parts[1], tr("Contenu", "Payload"))?;
    let mut rows = vec![(tr("Algorithme", "Algorithm").to_string(), header["alg"].as_str().unwrap_or("?").to_string())];
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
    for (key, label) in [("iss", tr("Émetteur", "Issuer")), ("sub", tr("Sujet", "Subject")), ("aud", tr("Destinataire", "Audience"))] {
        if let Some(v) = payload.get(key) {
            rows.push((label.into(), v.as_str().map(String::from).unwrap_or_else(|| v.to_string())));
        }
    }
    for (key, label) in [("iat", tr("Émis le", "Issued at")), ("nbf", tr("Valable à partir du", "Valid from")), ("exp", tr("Expire le", "Expires on"))] {
        if let Some(n) = payload.get(key).and_then(Value::as_i64) {
            let mut t = utc_text(n);
            if key == "exp" {
                t.push_str(if n < now { tr("  → EXPIRÉ", "  → EXPIRED") } else { tr("  → encore valable", "  → still valid") });
            }
            rows.push((label.into(), t));
        }
    }
    if !secret.is_empty() {
        let alg = header["alg"].as_str().unwrap_or("");
        let verdict = if alg == "HS256" && jwt_keys::looks_like_pem(secret) {
            tr("non vérifiée : HS256 utilise un secret partagé, pas une clé publique (ne mélangez pas les deux : c'est la base d'une attaque classique)", "not verified: HS256 uses a shared secret, not a public key (do not mix the two: it is the basis of a classic attack)").to_string()
        } else if alg == "HS256" {
            let expected = b64_encode(&hmac_sha256(secret.as_bytes(), format!("{}.{}", parts[0], parts[1]).as_bytes()), true);
            if expected == parts[2] {
                tr("VALIDE : la signature correspond à ce secret", "VALID: the signature matches this secret").to_string()
            } else {
                tr("INVALIDE : la signature ne correspond pas à ce secret (jeton modifié ou mauvais secret)", "INVALID: the signature does not match this secret (modified token or wrong secret)").to_string()
            }
        } else if jwt_keys::supports(alg) {
            if !jwt_keys::looks_like_pem(secret) {
                return Err(tf!("L'algorithme {alg} se vérifie avec une clé publique PEM (« -----BEGIN PUBLIC KEY----- ») dans le champ « Secret HMAC ou clé publique ».", "The {alg} algorithm is verified with a PEM public key (“-----BEGIN PUBLIC KEY-----”) in the “HMAC secret or PEM public key” field."));
            }
            jwt_keys::verify(alg, &format!("{}.{}", parts[0], parts[1]), parts[2], secret)?
        } else if alg.eq_ignore_ascii_case("none") {
            tr("sans objet : le jeton n'est pas signé", "not applicable: the token is not signed").to_string()
        } else {
            tf!("non vérifiable ici : algorithme {alg} non géré (gérés : HS256, RS256/384/512, PS256/384/512, ES256, ES384, EdDSA)", "cannot be verified here: algorithm {alg} not supported (supported: HS256, RS256/384/512, PS256/384/512, ES256, ES384, EdDSA)")
        };
        rows.push((tr("Signature", "Signature").to_string(), verdict));
    }
    let mut warnings = Vec::new();
    if header["alg"].as_str().is_some_and(|a| a.eq_ignore_ascii_case("none")) || parts[2].is_empty() {
        warnings.push(tr("Ce jeton n'est pas signé (alg « none » ou signature vide) : n'importe qui peut en fabriquer un.", "This token is not signed (alg “none” or empty signature): anyone can forge one."));
    }
    let mut text = tf!(
        "En-tête :\n{}\n\nContenu :\n{}", "Header:\n{}\n\nPayload:\n{}",
        serde_json::to_string_pretty(&header).unwrap_or_default(),
        serde_json::to_string_pretty(&payload).unwrap_or_default()
    );
    if secret.is_empty() {
        text.push_str(tr("\n\nLa signature n'est pas vérifiée (aucun secret donné) : ne faites pas confiance à ce contenu sans la contrôler côté serveur.", "\n\nThe signature is not verified (no secret given): do not trust this content without checking it server-side."));
    }
    for w in warnings {
        text.push_str(&tf!("\n\nATTENTION : {w}", "\n\nWARNING: {w}"));
    }
    Ok(Output::table(rows).with_text(text))
}

// ---------- SSH ----------

fn ssh_fingerprint(text: &str) -> Result<Output, String> {
    let line = text.lines().map(str::trim).find(|l| !l.is_empty() && !l.starts_with('#')).unwrap_or("");
    let fields: Vec<&str> = line.split_whitespace().collect();
    let blob_text = fields.iter().find(|f| f.starts_with("AAAA")).copied().ok_or(tr("Collez une clé publique SSH : « ssh-ed25519 AAAA… commentaire » (fichier .pub ou authorized_keys).", "Paste an SSH public key: “ssh-ed25519 AAAA… comment” (.pub file or authorized_keys)."))?;
    let blob = b64_decode(blob_text)?;
    if blob.len() < 4 {
        return Err(tr("Clé trop courte.", "Key too short.").into());
    }
    let n = u32::from_be_bytes([blob[0], blob[1], blob[2], blob[3]]) as usize;
    let kind = blob.get(4..4 + n).and_then(|b| std::str::from_utf8(b).ok()).ok_or(tr("Clé SSH illisible (type de clé introuvable).", "Unreadable SSH key (key type not found)."))?;
    let sha = b64_encode(&Sha256::digest(&blob), false).trim_end_matches('=').to_string();
    let md5 = Md5::digest(&blob).iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(":");
    let mut rows = vec![
        (tr("Type de clé", "Key type").to_string(), kind.to_string()),
        (tr("Empreinte SHA-256", "SHA-256 fingerprint").into(), format!("SHA256:{sha}")),
        (tr("Empreinte MD5 (anciens outils)", "MD5 fingerprint (old tools)").into(), format!("MD5:{md5}")),
    ];
    if let Some(comment) = fields.iter().skip_while(|f| !f.starts_with("AAAA")).nth(1) {
        rows.push((tr("Commentaire", "Comment").into(), (*comment).to_string()));
    }
    if kind == "ssh-rsa" || kind == "ssh-dss" {
        rows.push((tr("Remarque", "Note").into(), if kind == "ssh-dss" { tr("Les clés DSA sont abandonnées : à remplacer.", "DSA keys are deprecated: replace them.").into() } else { tr("Vérifiez que la clé RSA fait au moins 3072 bits ; ed25519 est préférable.", "Check that the RSA key is at least 3072 bits; ed25519 is preferable.").into() }));
    }
    Ok(Output::table(rows))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(action: &str, text: &str) -> Result<Output, UtilityError> {
        EncodingToolbox.run(&Input::new().with("action", action).with("text", text))
    }
    fn value(out: &Output, label: &str) -> String {
        out.table.iter().find(|e| e.label == label).map(|e| e.value.clone()).unwrap_or_default()
    }

    #[test]
    fn hashes_match_known_values() {
        let out = run("hash", "abc").unwrap();
        assert_eq!(value(&out, "SHA-256"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        assert_eq!(value(&out, "SHA-1"), "a9993e364706816aba3e25717850c26c9cd0d89d");
        assert_eq!(value(&out, "MD5"), "900150983cd24fb0d6963f7d28e17f72");
        assert!(value(&out, "SHA-512").starts_with("ddaf35a193617aba"));
    }

    #[test]
    fn base64_round_trip_and_variants() {
        for (plain, enc) in [("", ""), ("f", "Zg=="), ("fo", "Zm8="), ("foo", "Zm9v"), ("foobar", "Zm9vYmFy")] {
            assert_eq!(b64_encode(plain.as_bytes(), false), enc);
            assert_eq!(b64_decode(enc).unwrap(), plain.as_bytes());
        }
        assert_eq!(b64_decode("Zm9v\nYmFy").unwrap(), b"foobar");
        assert_eq!(b64_decode("Zg").unwrap(), b"f");
        assert_eq!(b64_decode("_-8").unwrap(), vec![0xff, 0xef]);
        assert_eq!(b64_encode(&[0xff, 0xef], true), "_-8");
        assert!(b64_decode("a$b").is_err() && b64_decode("A").is_err());
        assert_eq!(run("b64_decode", "w6k=").unwrap().text, "é");
        assert!(value(&run("b64_decode", "/+8=").unwrap(), "Contenu").contains("binaires"));
    }

    #[test]
    fn hex_and_url() {
        assert_eq!(run("hex_encode", "Hi").unwrap().text, "4869");
        assert_eq!(run("hex_decode", "48:69").unwrap().text, "Hi");
        assert!(run("hex_decode", "4g").is_err() && run("hex_decode", "486").is_err());
        assert_eq!(run("url_encode", "a b&é/~").unwrap().text, "a%20b%26%C3%A9%2F~");
        assert_eq!(run("url_decode", "a%20b+c%C3%A9").unwrap().text, "a b cé");
        assert!(run("url_decode", "%zz").is_err() && run("url_decode", "%4").is_err());
    }

    #[test]
    fn unix_dates_both_ways() {
        assert_eq!(utc_text(0), "01/01/1970 00:00:00 UTC");
        assert_eq!(utc_text(1_000_000_000), "09/09/2001 01:46:40 UTC");
        assert_eq!(utc_text(1_709_164_800), "29/02/2024 00:00:00 UTC");
        for d in [-1000, 0, 365, 11_016, 20_000, 47_482] {
            let (y, m, dd) = civil_from_days(d);
            assert_eq!(days_from_civil(y, m, dd), d);
        }
        let out = run("time", "2026-12-07 05:38:00").unwrap();
        assert_eq!(value(&out, "Date Unix (secondes)"), "1796621880");
        assert_eq!(value(&run("time", "07/12/2026 05:38").unwrap(), "Date Unix (secondes)"), "1796621880");
        assert!(value(&run("time", "1796621880000").unwrap(), "Interprété comme").contains("milli"));
        assert!(value(&run("time", "").unwrap(), "Date").ends_with("UTC"));
        assert!(run("time", "demain").is_err() && run("time", "2026-13-40").is_err());
    }

    #[test]
    fn jwt_is_decoded_and_flagged() {
        let header = b64_encode(br#"{"alg":"HS256","typ":"JWT"}"#, true);
        let payload = b64_encode(br#"{"sub":"eliot","iss":"multitool","exp":1000000000}"#, true);
        let out = run("jwt", &format!("Bearer {header}.{payload}.c2ln")).unwrap();
        assert!(out.text.contains("aucun secret"));
        assert_eq!(value(&out, "Algorithme"), "HS256");
        assert_eq!(value(&out, "Sujet"), "eliot");
        assert!(value(&out, "Expire le").contains("EXPIRÉ"));
        assert!(!out.text.contains("ATTENTION"));
        let none = b64_encode(br#"{"alg":"none"}"#, true);
        assert!(run("jwt", &format!("{none}.{payload}.")).unwrap().text.contains("ATTENTION"));
        assert!(run("jwt", "a.b").is_err() && run("jwt", "!!.!!.!!").is_err());
    }

    #[test]
    fn ssh_fingerprints_match_ssh_keygen() {
        // Empreintes recalculées indépendamment (SHA-256 puis Base64 sans « = » ; MD5 en hexadécimal) avec Python : `ssh-keygen` n'est pas installé ici.
        let key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl test@multitool";
        let out = run("ssh", key).unwrap();
        assert_eq!(value(&out, "Type de clé"), "ssh-ed25519");
        assert_eq!(value(&out, "Empreinte SHA-256"), "SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU");
        assert_eq!(value(&out, "Commentaire"), "test@multitool");
        assert_eq!(value(&out, "Empreinte MD5 (anciens outils)"), "MD5:65:96:2d:fc:e8:d5:a9:11:64:0c:0f:ea:00:6e:5b:bd");
        assert!(run("ssh", "bonjour").is_err());
    }

    #[test]
    fn empty_text_and_unknown_action_are_refused() {
        assert!(run("hash", "  ").is_err());
        assert!(run("nope", "x").is_err());
    }

    #[test]
    fn checksums_hmac_uuid_and_jwt_signature() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        assert_eq!(adler32(b"Wikipedia"), 0x11E6_0398);
        // Vecteur de test RFC 4231 n°2
        assert_eq!(hex(&hmac_sha256(b"Jefe", b"what do ya want for nothing?")), "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
        let ids = uuids(3).unwrap().text;
        let lines: Vec<&str> = ids.lines().collect();
        assert_eq!(lines.len(), 3);
        assert!(lines.iter().all(|l| l.len() == 36 && l.as_bytes()[14] == b'4' && "89ab".contains(l.as_bytes()[19] as char)));
        assert_ne!(lines[0], lines[1]);
        assert!(uuids(0).is_err() && uuids(51).is_err());
        let header = b64_encode(br#"{"alg":"HS256","typ":"JWT"}"#, true);
        let payload = b64_encode(br#"{"sub":"eliot"}"#, true);
        let signature = b64_encode(&hmac_sha256(b"secret", format!("{header}.{payload}").as_bytes()), true);
        let token = format!("{header}.{payload}.{signature}");
        let good = jwt(&token, "secret").unwrap();
        assert!(value(&good, "Signature").starts_with("VALIDE"));
        assert!(value(&jwt(&token, "autre").unwrap(), "Signature").starts_with("INVALIDE"));
        assert!(run("crc", "123456789").unwrap().table[0].value == "cbf43926");
        assert!(run("uuid", "").is_ok());
    }

    fn jwt_verdict(token: &str, key: &str) -> Result<String, String> {
        jwt(token, key).map(|out| value(&out, "Signature"))
    }

    #[test]
    fn asymmetric_signatures_are_verified_with_public_keys() {
        use super::test_vectors::*;
        for (token, key) in [
            (TOKEN_RS256, RSA_PUBLIC),
            (TOKEN_PS256, RSA_PUBLIC),
            (TOKEN_RS256, RSA_CERTIFICATE),
            (TOKEN_ES256, EC_P256_PUBLIC),
            (TOKEN_ES384, EC_P384_PUBLIC),
            (TOKEN_EDDSA, ED25519_PUBLIC),
        ] {
            let verdict = jwt_verdict(token, key).unwrap();
            assert!(verdict.starts_with("VALIDE"), "{verdict}");
        }
        // Mauvaise clé : même type mais autre paire.
        assert!(jwt_verdict(TOKEN_RS256, RSA_PUBLIC_OTHER).unwrap().starts_with("INVALIDE"));
        // Contenu modifié : on remplace `eliot` par `pirate` dans le contenu (même longueur Base64 évitée : on refait le Base64).
        let parts: Vec<&str> = TOKEN_ES256.split('.').collect();
        let forged_payload = b64_encode(br#"{"sub":"pirate","iss":"multitool","exp":4102444800}"#, true);
        let forged = format!("{}.{forged_payload}.{}", parts[0], parts[2]);
        assert!(jwt_verdict(&forged, EC_P256_PUBLIC).unwrap().starts_with("INVALIDE"));
        // Signature tronquée ou illisible : jamais « valide ».
        let broken = format!("{}.{}.AAAA", parts[0], parts[1]);
        assert!(jwt_verdict(&broken, EC_P256_PUBLIC).unwrap().starts_with("INVALIDE"));
    }

    #[test]
    fn jwt_key_mistakes_are_explained() {
        use super::test_vectors::*;
        // Type de clé qui ne correspond pas à l'algorithme.
        let err = jwt_verdict(TOKEN_RS256, EC_P256_PUBLIC).unwrap_err();
        assert!(err.contains("RS256") && err.contains("RSA") && err.contains("EC P-256"), "{err}");
        // Clé P-384 pour un jeton ES256.
        assert!(jwt_verdict(TOKEN_ES256, EC_P384_PUBLIC).unwrap_err().contains("P-384"));
        // Algorithme asymétrique sans clé PEM : on explique quoi fournir au lieu de dire « invalide ».
        assert!(jwt_verdict(TOKEN_RS256, "secret").unwrap_err().contains("clé publique"));
        // Une clé privée n'est jamais acceptée ni recopiée.
        let private = "-----BEGIN PRIVATE KEY-----\nTRESSECRET\n-----END PRIVATE KEY-----";
        let err = jwt_verdict(TOKEN_RS256, private).unwrap_err();
        assert!(err.contains("PRIVÉE") && !err.contains("TRESSECRET"));
        assert!(jwt_verdict(TOKEN_RS256, "-----BEGIN PUBLIC KEY-----\n!!!\n-----END PUBLIC KEY-----").is_err());
        assert!(jwt_verdict(TOKEN_RS256, "-----BEGIN PUBLIC KEY-----\nAAAA").is_err());
    }

    #[test]
    fn hs256_token_is_not_checked_against_a_public_key() {
        use super::test_vectors::RSA_PUBLIC;
        let header = b64_encode(br#"{"alg":"HS256","typ":"JWT"}"#, true);
        let payload = b64_encode(br#"{"sub":"eliot"}"#, true);
        let signature = b64_encode(&hmac_sha256(RSA_PUBLIC.as_bytes(), format!("{header}.{payload}").as_bytes()), true);
        // Même si la signature « colle » avec le texte de la clé publique, on refuse de valider (confusion d'algorithme).
        let verdict = jwt_verdict(&format!("{header}.{payload}.{signature}"), RSA_PUBLIC).unwrap();
        assert!(verdict.starts_with("non vérifiée") && verdict.contains("clé publique"), "{verdict}");
    }

    #[test]
    fn password_actions_work_through_the_toolbox() {
        let out = run("password", "16 3").unwrap();
        assert_eq!(out.text.lines().count(), 3);
        assert!(run("password", "5").is_err());
        assert!(run("password", "").unwrap().text.lines().count() == 5);
        let input = Input::new().with("action", "strength").with("text", "").with("password", "123456");
        let out = EncodingToolbox.run(&input).unwrap();
        assert_eq!(value(&out, "Appréciation"), "très faible");
        assert!(!out.text.contains("123456"));
        let missing = Input::new().with("action", "strength").with("text", "");
        assert!(EncodingToolbox.run(&missing).is_err());
    }

    #[test]
    fn english_labels_dates_passwords_and_errors() {
        use multitool_core::i18n::{with_lang, Lang};
        with_lang(Lang::En, || {
            assert_eq!(utc_text(1_000_000_000), "2001-09-09 01:46:40 UTC");
            let out = run("time", "2026-12-07 05:38:00").unwrap();
            assert_eq!(value(&out, "Unix date (seconds)"), "1796621880");
            assert!(value(&run("time", "1796621880000").unwrap(), "Interpreted as").contains("milli"));
            assert!(run("time", "tomorrow").unwrap_err().to_string().starts_with("Enter a number (Unix date)"));
            assert!(run("hash", "  ").unwrap_err().to_string().starts_with("Enter the text to process"));
            assert!(run("nope", "x").unwrap_err().to_string().starts_with("Unknown operation"));
            let err = run("b64_decode", "ab!d").unwrap_err().to_string();
            assert!(err.contains("not allowed in Base64"), "{err}");
            let zones = run("timezone", "2026-12-25 14:30 Paris → Tokyo Cairo").unwrap();
            assert_eq!(zones.table[0].label, "Start time (Europe/Paris)");
            assert_eq!(value(&zones, "Start time (Europe/Paris)"), "Fri 25 Dec 2026 14:30 (UTC+1)");
            assert!(value(&zones, "Asia/Tokyo").starts_with("Fri 25 Dec 2026 22:30 (UTC+9)"), "{:?}", zones.table);
            assert!(value(&zones, "Africa/Cairo").starts_with("Fri 25 Dec 2026 15:30"), "{:?}", zones.table);
            assert_eq!(zones.table.last().unwrap().label, "Unix timestamp");
            let unknown = run("timezone", "2026-12-25 14:30 Atlantis").unwrap_err().to_string();
            assert!(unknown.starts_with("Unknown time zone “Atlantis”"), "{unknown}");
            let list = run("password", "16 3 readable simple").unwrap();
            assert_eq!(list.table[0].label, "Password 1");
            assert!(value(&list, "Alphabet").ends_with("(without 0 O 1 l I)"), "{:?}", list.table);
            assert!(run("password", "5").unwrap_err().to_string().starts_with("The length must be between 8 and 128"));
            assert!(run("password", "vingt").unwrap_err().to_string().contains("is not understood"));
            let input = Input::new().with("action", "strength").with("text", "").with("password", "123456");
            let out = EncodingToolbox.run(&input).unwrap();
            assert_eq!(value(&out, "Assessment"), "very weak");
            assert!(value(&out, "Remarks").contains("sequence of consecutive characters"), "{:?}", out.table);
            assert!(out.text.starts_with("Local estimate"), "{}", out.text);
            let missing = Input::new().with("action", "strength").with("text", "");
            assert!(EncodingToolbox.run(&missing).unwrap_err().to_string().contains("hidden “Password to evaluate” field"));
            let header = b64_encode(br#"{"alg":"HS256","typ":"JWT"}"#, true);
            let payload = b64_encode(br#"{"sub":"eliot"}"#, true);
            let signature = b64_encode(&hmac_sha256(b"secret", format!("{header}.{payload}").as_bytes()), true);
            let token = format!("{header}.{payload}.{signature}");
            assert!(value(&jwt(&token, "secret").unwrap(), "Signature").starts_with("VALID:"));
            assert!(value(&jwt(&token, "other").unwrap(), "Signature").starts_with("INVALID:"));
            assert!(jwt(&token, "").unwrap().text.contains("The signature is not verified"));
            assert!(jwt("a.b", "").unwrap_err().starts_with("A JWT token has three parts"));
        });
    }
}
