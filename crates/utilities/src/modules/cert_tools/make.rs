//! Création d'un certificat auto-signé ou d'une demande de certificat (CSR), avec sa clé privée, et écriture des fichiers.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use multitool_core::i18n::tr;
use multitool_core::tf;
use rcgen::{CertificateParams, DistinguishedName, DnType, DnValue, ExtendedKeyUsagePurpose, Ia5String, IsCa, KeyPair, KeyUsagePurpose, SanType, SerialNumber};
use time::OffsetDateTime;

use super::names::{self, Name};
use crate::util::part_path;

/// Type de clé créée. `rcgen` s'appuie sur `ring`, qui ne sait pas créer de clé RSA : on propose donc les courbes elliptiques.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyKind {
    P256,
    P384,
    Ed25519,
}

impl KeyKind {
    pub fn from_id(id: &str) -> Option<KeyKind> {
        match id {
            "" | "p256" => Some(KeyKind::P256),
            "p384" => Some(KeyKind::P384),
            "ed25519" => Some(KeyKind::Ed25519),
            _ => None,
        }
    }

    fn algorithm(self) -> &'static rcgen::SignatureAlgorithm {
        match self {
            KeyKind::P256 => &rcgen::PKCS_ECDSA_P256_SHA256,
            KeyKind::P384 => &rcgen::PKCS_ECDSA_P384_SHA384,
            KeyKind::Ed25519 => &rcgen::PKCS_ED25519,
        }
    }
}

pub struct Params {
    pub names: Vec<Name>,
    pub organization: String,
    /// Code pays à deux lettres, ou vide.
    pub country: String,
    pub days: u32,
    pub key: KeyKind,
}

/// Début de validité : une heure avant la création, pour qu'une horloge un peu en retard n'écarte pas le certificat.
const BACKDATE_SECONDS: i64 = 3600;

pub struct Made {
    /// Certificat ou demande, au format PEM.
    pub public_pem: String,
    pub public_der: Vec<u8>,
    /// Clé privée au format PEM (PKCS#8) : à écrire dans un fichier, jamais à afficher.
    pub key_pem: String,
}

fn subject(params: &Params) -> Result<DistinguishedName, String> {
    // Ordre habituel des certificats : pays, organisation, nom commun.
    let mut dn = DistinguishedName::new();
    let country = params.country.trim();
    if !country.is_empty() {
        if country.len() != 2 || !country.bytes().all(|b| b.is_ascii_alphabetic()) {
            return Err(tr("Le pays s'écrit avec son code à deux lettres (FR, BE, CH, CA…).", "The country is written as its two-letter code (FR, BE, CH, CA…).").into());
        }
        let code = country.to_ascii_uppercase();
        dn.push(DnType::CountryName, DnValue::PrintableString(code.as_str().try_into().map_err(|_| tr("Code pays non valide.", "Invalid country code.").to_string())?));
    }
    let organization = params.organization.trim();
    if !organization.is_empty() {
        if organization.chars().count() > 64 || organization.chars().any(char::is_control) {
            return Err(tr("L'organisation doit faire 64 caractères au plus, sans caractère de commande.", "The organisation must be 64 characters at most, with no control character.").into());
        }
        dn.push(DnType::OrganizationName, organization);
    }
    dn.push(DnType::CommonName, names::common_name(&params.names)?);
    Ok(dn)
}

fn alt_names(names: &[Name]) -> Result<Vec<SanType>, String> {
    names
        .iter()
        .map(|n| match n {
            Name::Ip(ip) => Ok(SanType::IpAddress(*ip)),
            Name::Dns(d) => Ia5String::try_from(d.as_str()).map(SanType::DnsName).map_err(|e| tf!("Nom « {d} » refusé : {e}", "Name “{d}” refused: {e}")),
        })
        .collect()
}

/// Rend un tirage de 16 octets utilisable comme numéro de série : positif (bit de poids fort à 0) et sans octet nul en tête.
pub fn serial_bytes(mut bytes: [u8; 16]) -> [u8; 16] {
    bytes[0] = (bytes[0] & 0x7f) | 0x01;
    bytes
}

/// Numéro de série aléatoire de 16 octets, positif.
fn random_serial() -> Result<SerialNumber, String> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|e| tf!("Aucune source d'aléa disponible : {e}", "No source of randomness available: {e}"))?;
    Ok(SerialNumber::from_slice(&serial_bytes(bytes)))
}

fn base_params(params: &Params) -> Result<CertificateParams, String> {
    let mut p = CertificateParams::default();
    p.distinguished_name = subject(params)?;
    p.subject_alt_names = alt_names(&params.names)?;
    Ok(p)
}

fn key_pair(kind: KeyKind) -> Result<KeyPair, String> {
    KeyPair::generate_for(kind.algorithm()).map_err(|e| tf!("Création de la clé impossible : {e}", "Cannot create the key: {e}"))
}

fn date(ts: i64) -> Result<OffsetDateTime, String> {
    OffsetDateTime::from_unix_timestamp(ts).map_err(|e| tf!("Date hors limites : {e}", "Date out of range: {e}"))
}

/// Certificat auto-signé pour un serveur (noms alternatifs, usage « signature numérique » et « authentification de serveur »), valable `days` jours.
pub fn self_signed(params: &Params, now: i64) -> Result<Made, String> {
    let mut p = base_params(params)?;
    p.not_before = date(now - BACKDATE_SECONDS)?;
    p.not_after = date(now + i64::from(params.days) * 86_400)?;
    p.serial_number = Some(random_serial()?);
    p.is_ca = IsCa::ExplicitNoCa;
    p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let key = key_pair(params.key)?;
    let cert = p.self_signed(&key).map_err(|e| tf!("Création du certificat impossible : {e}", "Cannot create the certificate: {e}"))?;
    Ok(Made { public_pem: cert.pem(), public_der: cert.der().to_vec(), key_pem: key.serialize_pem() })
}

/// Demande de certificat (CSR) : le sujet, les noms alternatifs et la clé publique, signés avec la clé privée créée en même temps.
pub fn csr(params: &Params) -> Result<Made, String> {
    let p = base_params(params)?;
    let key = key_pair(params.key)?;
    let request = p.serialize_request(&key).map_err(|e| tf!("Création de la demande impossible : {e}", "Cannot create the request: {e}"))?;
    let pem = request.pem().map_err(|e| tf!("Écriture de la demande impossible : {e}", "Cannot write the request: {e}"))?;
    Ok(Made { public_pem: pem, public_der: request.der().to_vec(), key_pem: key.serialize_pem() })
}

fn taken(path: &Path) -> bool {
    path.symlink_metadata().is_ok() || part_path(path).symlink_metadata().is_ok()
}

/// Premiers noms `<stem>.<ext>` et `<stem>.key` dont aucun n'existe déjà (« … (2) » sinon) : rien n'est jamais remplacé.
pub fn free_pair(dir: &Path, stem: &str, public_ext: &str) -> (PathBuf, PathBuf) {
    for n in 1u32.. {
        let name = if n == 1 { stem.to_string() } else { format!("{stem} ({n})") };
        let public = dir.join(format!("{name}.{public_ext}"));
        let key = dir.join(format!("{name}.key"));
        if !taken(&public) && !taken(&key) {
            return (public, key);
        }
    }
    unreachable!("la boucle ne s'arrête qu'en renvoyant")
}

/// Écrit `content` dans un nouveau fichier (jamais un fichier existant) ; une clé privée n'est lisible que par son propriétaire sous Unix.
fn write_new(path: &Path, content: &str, private: bool) -> Result<(), String> {
    let part = part_path(path);
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    if private {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    #[cfg(not(unix))]
    let _ = private;
    let result = options.open(&part).and_then(|mut f| f.write_all(content.as_bytes()).and_then(|_| f.sync_all())).and_then(|_| fs::rename(&part, path));
    if let Err(e) = result {
        let _ = fs::remove_file(&part);
        return Err(tf!("Écriture de « {} » impossible : {e}", "Cannot write “{}”: {e}", path.display()));
    }
    Ok(())
}

/// Écrit le certificat (ou la demande) et la clé privée dans `dir` ; renvoie leurs chemins.
pub fn write_pair(dir: &Path, stem: &str, public_ext: &str, made: &Made) -> Result<(PathBuf, PathBuf), String> {
    if !dir.is_dir() {
        return Err(tf!("Le dossier « {} » n'existe pas.", "The folder “{}” does not exist.", dir.display()));
    }
    let (public, key) = free_pair(dir, stem, public_ext);
    write_new(&key, &made.key_pem, true)?;
    if let Err(e) = write_new(&public, &made.public_pem, false) {
        let _ = fs::remove_file(&key);
        return Err(e);
    }
    Ok((public, key))
}
