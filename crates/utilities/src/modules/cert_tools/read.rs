//! Lecture d'un fichier de certificats : PEM (un ou plusieurs blocs) ou DER ; certificats, demandes (CSR), clés (seulement signalées).

use std::fs;
use std::path::Path;

use multitool_core::i18n::tr;
use multitool_core::tf;
use sha1::Sha1;
use sha2::{Digest, Sha256};
use x509_parser::prelude::*;

use crate::modules::tls_cert::{date, days_left, expiry_text, key_description, signature_name};

/// Taille maximale d'un fichier lu.
const MAX_FILE: u64 = 5 * 1024 * 1024;
/// Nombre maximal de blocs lus dans un fichier.
const MAX_BLOCKS: usize = 200;
/// Noms alternatifs montrés au plus par certificat.
const MAX_SHOWN_NAMES: usize = 50;

#[derive(Debug)]
pub enum Block {
    Cert(Vec<u8>),
    Csr(Vec<u8>),
    /// Clé privée : seule l'étiquette est gardée, le contenu n'est ni lu ni gardé.
    PrivateKey(String),
    PublicKey,
    Other(String),
}

#[derive(Debug)]
pub struct Loaded {
    pub pem: bool,
    pub blocks: Vec<Block>,
    /// Blocs au-delà de `MAX_BLOCKS`, non lus.
    pub unread: usize,
}

/// Lit le fichier et le découpe en blocs.
pub fn load(path: &Path) -> Result<Loaded, String> {
    let meta = fs::metadata(path).map_err(|e| tf!("Impossible de lire « {} » : {e}", "Cannot read “{}”: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(tf!("« {} » n'est pas un fichier.", "“{}” is not a file.", path.display()));
    }
    if meta.len() > MAX_FILE {
        return Err(tf!("Fichier trop gros pour un fichier de certificats ({} Mo au plus).", "File too big for a certificate file ({} MB at most).", MAX_FILE / 1024 / 1024));
    }
    let data = fs::read(path).map_err(|e| tf!("Impossible de lire « {} » : {e}", "Cannot read “{}”: {e}", path.display()))?;
    parse_bytes(&data)
}

pub fn parse_bytes(data: &[u8]) -> Result<Loaded, String> {
    if data.is_empty() {
        return Err(tr("Le fichier est vide.", "The file is empty.").into());
    }
    if data.windows(10).any(|w| w == b"-----BEGIN") {
        return parse_pem(data);
    }
    // Sans en-tête PEM : un certificat ou une demande au format DER.
    if parse_x509_certificate(data).is_ok() {
        return Ok(Loaded { pem: false, blocks: vec![Block::Cert(data.to_vec())], unread: 0 });
    }
    if X509CertificationRequest::from_der(data).is_ok() {
        return Ok(Loaded { pem: false, blocks: vec![Block::Csr(data.to_vec())], unread: 0 });
    }
    Err(tr(
        "Fichier non reconnu : ni PEM (« -----BEGIN … »), ni certificat ou demande au format DER. Les fichiers .pfx et .p12 (protégés par mot de passe) ne sont pas lus : exportez le certificat en PEM.",
        "File not recognised: neither PEM (“-----BEGIN …”) nor a certificate or request in DER format. .pfx and .p12 files (password-protected) are not read: export the certificate as PEM.",
    )
    .into())
}

fn parse_pem(data: &[u8]) -> Result<Loaded, String> {
    let mut blocks = Vec::new();
    let mut unread = 0;
    for pem in Pem::iter_from_buffer(data) {
        let Ok(pem) = pem else { break };
        if blocks.len() >= MAX_BLOCKS {
            unread += 1;
            continue;
        }
        let label = pem.label.to_ascii_uppercase();
        blocks.push(match label.as_str() {
            "CERTIFICATE" | "X509 CERTIFICATE" | "TRUSTED CERTIFICATE" => Block::Cert(pem.contents),
            "CERTIFICATE REQUEST" | "NEW CERTIFICATE REQUEST" => Block::Csr(pem.contents),
            l if l.ends_with("PRIVATE KEY") => Block::PrivateKey(pem.label),
            "PUBLIC KEY" | "RSA PUBLIC KEY" => Block::PublicKey,
            _ => Block::Other(pem.label),
        });
    }
    if blocks.is_empty() {
        return Err(tr(
            "Aucun bloc PEM lisible dans ce fichier (« -----BEGIN … » trouvé, mais pas de bloc complet).",
            "No readable PEM block in this file (“-----BEGIN …” found, but no complete block).",
        )
        .into());
    }
    Ok(Loaded { pem: true, blocks, unread })
}

// ---------------------------------------------------------------------------------------------------------------------------
// Description d'un certificat

pub type Rows = Vec<(String, String)>;

/// Ce qu'on dit d'un bloc : des lignes « propriété : valeur » et des remarques.
#[derive(Debug, Default)]
pub struct Described {
    pub rows: Rows,
    pub notes: Vec<String>,
    /// Sujet égal à l'émetteur.
    pub self_issued: bool,
    /// Dernier jour de validité.
    pub not_after: Option<i64>,
    /// Résultat de la vérification de la signature, `None` si elle n'a pas pu être faite.
    pub signature_ok: Option<bool>,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":")
}

pub fn sha256(data: &[u8]) -> String {
    hex(&Sha256::digest(data))
}

fn sha1(data: &[u8]) -> String {
    hex(&Sha1::digest(data))
}

/// « 2026-12-26 08:51:03 UTC » pour un horodatage Unix.
pub fn date_time(ts: i64) -> String {
    let rest = ts.rem_euclid(86_400);
    format!("{} {:02}:{:02}:{:02} UTC", date(ts), rest / 3600, rest % 3600 / 60, rest % 60)
}

fn names_text(general_names: &[GeneralName]) -> String {
    let mut shown: Vec<String> = Vec::new();
    for n in general_names {
        let text = match n {
            GeneralName::DNSName(d) => (*d).to_string(),
            GeneralName::IPAddress(b) if b.len() == 4 => std::net::Ipv4Addr::new(b[0], b[1], b[2], b[3]).to_string(),
            GeneralName::IPAddress(b) if b.len() == 16 => {
                let mut a = [0u8; 16];
                a.copy_from_slice(b);
                std::net::Ipv6Addr::from(a).to_string()
            }
            GeneralName::RFC822Name(m) => format!("{}: {m}", tr("e-mail", "email")),
            GeneralName::URI(u) => format!("URI: {u}"),
            other => format!("{other}"),
        };
        shown.push(text);
    }
    let total = shown.len();
    shown.truncate(MAX_SHOWN_NAMES);
    let mut text = shown.join(", ");
    if total > MAX_SHOWN_NAMES {
        text.push_str(&tf!(" … ({} noms au total)", " … ({} names in all)", total));
    }
    text
}

fn key_usage_text(ku: &KeyUsage) -> String {
    let flags = [
        (ku.digital_signature(), tr("signature numérique", "digital signature")),
        (ku.non_repudiation(), tr("non-répudiation", "non-repudiation")),
        (ku.key_encipherment(), tr("chiffrement de clé", "key encipherment")),
        (ku.data_encipherment(), tr("chiffrement de données", "data encipherment")),
        (ku.key_agreement(), tr("accord de clé", "key agreement")),
        (ku.key_cert_sign(), tr("signature de certificats", "certificate signing")),
        (ku.crl_sign(), tr("signature de listes de révocation", "CRL signing")),
        (ku.encipher_only(), tr("chiffrement seulement", "encipher only")),
        (ku.decipher_only(), tr("déchiffrement seulement", "decipher only")),
    ];
    flags.iter().filter(|(on, _)| *on).map(|(_, name)| *name).collect::<Vec<_>>().join(", ")
}

fn ext_key_usage_text(eku: &ExtendedKeyUsage) -> String {
    let mut items: Vec<String> = Vec::new();
    let known = [
        (eku.any, tr("tous usages", "any purpose")),
        (eku.server_auth, tr("authentification de serveur", "server authentication")),
        (eku.client_auth, tr("authentification de client", "client authentication")),
        (eku.code_signing, tr("signature de code", "code signing")),
        (eku.email_protection, tr("courrier électronique", "email protection")),
        (eku.time_stamping, tr("horodatage", "time stamping")),
        (eku.ocsp_signing, tr("réponses OCSP", "OCSP signing")),
    ];
    items.extend(known.iter().filter(|(on, _)| *on).map(|(_, n)| (*n).to_string()));
    items.extend(eku.other.iter().map(|o| format!("OID {}", o.to_id_string())));
    items.join(", ")
}

/// Rangée « valeur de l'extension » pour un certificat déjà décodé.
fn push_extensions(cert: &X509Certificate, d: &mut Described) {
    if let Ok(Some(ku)) = cert.key_usage() {
        let text = key_usage_text(ku.value);
        if !text.is_empty() {
            d.rows.push((tr("Usages de la clé", "Key usage").to_string(), text));
        }
    }
    if let Ok(Some(eku)) = cert.extended_key_usage() {
        let text = ext_key_usage_text(eku.value);
        if !text.is_empty() {
            d.rows.push((tr("Usages étendus", "Extended key usage").to_string(), text));
        }
    }
    if let Ok(Some(bc)) = cert.basic_constraints() {
        let value = match (bc.value.ca, bc.value.path_len_constraint) {
            (true, Some(n)) => tf!("autorité de certification, longueur de chaîne maximale {n}", "certificate authority, maximum chain length {n}"),
            (true, None) => tr("autorité de certification, sans limite de chaîne", "certificate authority, no chain length limit").to_string(),
            (false, _) => tr("pas une autorité de certification", "not a certificate authority").to_string(),
        };
        d.rows.push((tr("Contrainte de base", "Basic constraints").to_string(), value));
    }
    for ext in cert.extensions() {
        match ext.parsed_extension() {
            ParsedExtension::SubjectKeyIdentifier(k) => d.rows.push((tr("Identifiant de la clé (SKI)", "Key identifier (SKI)").to_string(), hex(k.0))),
            ParsedExtension::AuthorityKeyIdentifier(a) => {
                if let Some(k) = &a.key_identifier {
                    d.rows.push((tr("Identifiant de la clé de l'émetteur (AKI)", "Issuer key identifier (AKI)").to_string(), hex(k.0)));
                }
            }
            _ => {}
        }
    }
}

/// Signatures RSA avec SHA-1 ou MD5 : plus sûres depuis longtemps (ce sont celles que `signature_name` marque « obsolète »).
pub fn obsolete_signature(oid: &str) -> bool {
    matches!(oid, "1.2.840.113549.1.1.5" | "1.2.840.113549.1.1.4")
}

fn push_remarks(cert: &X509Certificate, name_count: usize, now: i64, d: &mut Described) {
    let (from, to) = (cert.validity().not_before.timestamp(), cert.validity().not_after.timestamp());
    if now < from {
        d.notes.push(tf!("pas encore valable (début le {}).", "not valid yet (starts on {}).", date(from)));
    } else if now > to {
        d.notes.push(tr("expiré.", "expired.").to_string());
    }
    if obsolete_signature(&cert.signature_algorithm.algorithm.to_id_string()) {
        d.notes.push(tr("signature avec un algorithme obsolète (SHA-1 ou MD5).", "signature with an obsolete algorithm (SHA-1 or MD5).").to_string());
    }
    let key = key_description(cert.public_key());
    if key.strip_prefix("RSA ").and_then(|k| k.split_whitespace().next()).and_then(|b| b.parse::<u32>().ok()).is_some_and(|b| b < 2048) {
        d.notes.push(tr("clé RSA de moins de 2048 bits : trop faible.", "RSA key under 2048 bits: too weak.").to_string());
    }
    if name_count == 0 && !cert.is_ca() {
        d.notes.push(
            tr(
                "aucun nom alternatif (SAN) : Chrome (depuis la version 58) et Firefox (depuis la 48) ne regardent plus le nom commun, ce certificat serait refusé pour un site.",
                "no subject alternative name (SAN): Chrome (since version 58) and Firefox (since 48) no longer look at the common name, so this certificate would be refused for a website.",
            )
            .to_string(),
        );
    }
}

/// Décrit un certificat DER. `issuer` : le certificat qui le suit dans le fichier, pour vérifier sa signature.
pub fn describe_cert(der: &[u8], issuer: Option<&[u8]>, now: i64) -> Result<Described, String> {
    let (_, cert) = parse_x509_certificate(der).map_err(|e| tf!("certificat illisible : {e}", "unreadable certificate: {e}"))?;
    let mut d = Described { self_issued: cert.subject() == cert.issuer(), not_after: Some(cert.validity().not_after.timestamp()), ..Described::default() };
    let (from, to) = (cert.validity().not_before.timestamp(), cert.validity().not_after.timestamp());
    d.rows.push((tr("Sujet", "Subject").to_string(), cert.subject().to_string()));
    d.rows.push((tr("Émetteur", "Issuer").to_string(), cert.issuer().to_string()));
    let kind = if cert.is_ca() { tr("autorité de certification (CA)", "certificate authority (CA)") } else { tr("certificat d'utilisateur final (serveur, client…)", "end-entity certificate (server, client…)") };
    d.rows.push((tr("Nature", "Kind").to_string(), kind.to_string()));
    d.rows.push((tr("Valable à partir du", "Valid from").to_string(), date_time(from)));
    d.rows.push((tr("Valable jusqu'au", "Valid until").to_string(), format!("{} ({})", date_time(to), expiry_text(days_left(to, now)))));
    d.rows.push((tr("Durée de validité", "Validity period").to_string(), tf!("{} jours", "{} days", (to - from).div_euclid(86_400))));
    d.rows.push((tr("Numéro de série", "Serial number").to_string(), cert.raw_serial_as_string().to_uppercase()));
    let mut name_count = 0;
    if let Ok(Some(san)) = cert.subject_alternative_name() {
        name_count = san.value.general_names.len();
        d.rows.push((tr("Noms alternatifs (SAN)", "Subject alternative names (SAN)").to_string(), names_text(&san.value.general_names)));
    }
    d.rows.push((tr("Clé publique", "Public key").to_string(), key_description(cert.public_key())));
    d.rows.push((tr("Signature", "Signature").to_string(), signature_name(&cert.signature_algorithm.algorithm.to_id_string())));
    push_extensions(&cert, &mut d);
    d.rows.push((tr("Empreinte SHA-256", "SHA-256 fingerprint").to_string(), sha256(der)));
    d.rows.push((tr("Empreinte SHA-1", "SHA-1 fingerprint").to_string(), sha1(der)));
    push_remarks(&cert, name_count, now, &mut d);
    signature_check(&cert, issuer, &mut d);
    Ok(d)
}

/// Vérifie la signature : celle d'un certificat auto-signé avec sa propre clé, celle des autres avec le certificat suivant du fichier.
fn signature_check(cert: &X509Certificate, issuer: Option<&[u8]>, d: &mut Described) {
    let label = tr("Signature vérifiée", "Signature checked").to_string();
    let issuer_cert = issuer.and_then(|bytes| parse_x509_certificate(bytes).ok().map(|(_, c)| c));
    // Le certificat suivant ne sert que s'il porte bien le nom de l'émetteur : un fichier peut réunir des certificats sans lien.
    let issuer_cert = issuer_cert.filter(|i| i.subject() == cert.issuer());
    let result = if d.self_issued {
        Some((cert.verify_signature(None), tr("par sa propre clé", "with its own key")))
    } else {
        issuer_cert.as_ref().map(|i| (cert.verify_signature(Some(i.public_key())), tr("par le certificat suivant du fichier", "with the next certificate of the file")))
    };
    match result {
        Some((Ok(()), by)) => {
            d.signature_ok = Some(true);
            d.rows.push((label, tf!("oui, {by}", "yes, {by}")));
        }
        Some((Err(X509Error::SignatureUnsupportedAlgorithm), _)) => d.rows.push((label, tr("impossible : algorithme non pris en charge", "impossible: unsupported algorithm").to_string())),
        Some((Err(_), by)) => {
            d.signature_ok = Some(false);
            d.rows.push((label, tf!("NON, la signature ne correspond pas ({by})", "NO, the signature does not match ({by})")));
            d.notes.push(tr("la signature est invalide : le certificat a été modifié ou n'est pas signé par ce que son émetteur annonce.", "the signature is invalid: the certificate was altered or is not signed by what its issuer claims.").to_string());
        }
        None => d.rows.push((label, tr("non vérifiable : le certificat de l'émetteur ne suit pas dans le fichier", "cannot be checked: the issuer's certificate does not follow in the file").to_string())),
    }
}

/// Décrit une demande de certificat (CSR) DER.
pub fn describe_csr(der: &[u8]) -> Result<Described, String> {
    let (_, csr) = X509CertificationRequest::from_der(der).map_err(|e| tf!("demande illisible : {e}", "unreadable request: {e}"))?;
    let info = &csr.certification_request_info;
    let mut d = Described::default();
    d.rows.push((tr("Sujet", "Subject").to_string(), info.subject.to_string()));
    d.rows.push((tr("Clé publique", "Public key").to_string(), key_description(&info.subject_pki)));
    d.rows.push((tr("Signature", "Signature").to_string(), signature_name(&csr.signature_algorithm.algorithm.to_id_string())));
    let mut name_count = 0;
    if let Some(extensions) = csr.requested_extensions() {
        for ext in extensions {
            match ext {
                ParsedExtension::SubjectAlternativeName(san) => {
                    name_count = san.general_names.len();
                    d.rows.push((tr("Noms demandés (SAN)", "Requested names (SAN)").to_string(), names_text(&san.general_names)));
                }
                ParsedExtension::KeyUsage(ku) => d.rows.push((tr("Usages demandés", "Requested key usage").to_string(), key_usage_text(ku))),
                ParsedExtension::ExtendedKeyUsage(eku) => d.rows.push((tr("Usages étendus demandés", "Requested extended key usage").to_string(), ext_key_usage_text(eku))),
                _ => {}
            }
        }
    }
    let verified = csr.verify_signature();
    d.signature_ok = match &verified {
        Ok(()) => Some(true),
        Err(X509Error::SignatureUnsupportedAlgorithm) => None,
        Err(_) => Some(false),
    };
    let check = match verified {
        Ok(()) => tr("oui : la demande est bien signée par la clé privée qui correspond à la clé publique ci-dessus", "yes: the request is signed by the private key matching the public key above").to_string(),
        Err(X509Error::SignatureUnsupportedAlgorithm) => tr("impossible : algorithme non pris en charge", "impossible: unsupported algorithm").to_string(),
        Err(_) => {
            d.notes.push(tr("la signature de la demande est invalide : elle a été modifiée ou est corrompue.", "the signature of the request is invalid: it was altered or is corrupt.").to_string());
            tr("NON, la signature ne correspond pas", "NO, the signature does not match").to_string()
        }
    };
    d.rows.push((tr("Signature vérifiée", "Signature checked").to_string(), check));
    d.rows.push((tr("Empreinte SHA-256", "SHA-256 fingerprint").to_string(), sha256(der)));
    if name_count == 0 {
        d.notes.push(tr("la demande ne contient aucun nom alternatif (SAN) : l'autorité risque de refuser ou de produire un certificat que les navigateurs refuseront.", "the request holds no subject alternative name (SAN): the authority may refuse it or issue a certificate that browsers will refuse.").to_string());
    }
    Ok(d)
}
