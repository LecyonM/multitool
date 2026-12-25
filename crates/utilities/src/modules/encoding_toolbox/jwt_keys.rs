//! Vérification de la signature d'un jeton JWT avec une clé publique : RS256/384/512, PS256/384/512, ES256, ES384 et EdDSA.
//! La clé se colle au format PEM (clé publique, ou certificat dont on prend la clé publique). Une clé privée est refusée.

use multitool_core::i18n::tr;
use multitool_core::tf;
use ring::signature::{self, UnparsedPublicKey, VerificationAlgorithm};
use x509_parser::prelude::*;

/// Type de clé reconnu dans le PEM, avec les octets que `ring` attend (RSAPublicKey DER, point EC non compressé, clé Ed25519 brute).
#[derive(Debug, PartialEq)]
pub enum KeyKind {
    Rsa,
    P256,
    P384,
    Ed25519,
}

impl KeyKind {
    /// Nom de l'algorithme de la clé (RSA, EC P-256, EC P-384, Ed25519).
    fn name(&self) -> &'static str {
        match self {
            KeyKind::Rsa => "RSA",
            KeyKind::P256 => "EC P-256",
            KeyKind::P384 => "EC P-384",
            KeyKind::Ed25519 => "Ed25519",
        }
    }
}

/// Indique si le texte ressemble à une clé ou à un certificat PEM (utile pour ne pas prendre une clé publique pour un secret HMAC).
pub fn looks_like_pem(text: &str) -> bool {
    text.contains("-----BEGIN ")
}

/// Premier bloc PEM du texte : (étiquette, octets décodés).
fn pem_block(text: &str) -> Result<(String, Vec<u8>), String> {
    let start = text.find("-----BEGIN ").ok_or(tr("Aucun bloc « -----BEGIN … ----- » trouvé : collez la clé publique au format PEM.", "No “-----BEGIN … -----” block found: paste the public key in PEM format."))?;
    let rest = &text[start + 11..];
    let label_end = rest.find("-----").ok_or(tr("En-tête PEM incomplet.", "Incomplete PEM header."))?;
    let label = rest[..label_end].to_string();
    let body_start = label_end + 5;
    let end_marker = format!("-----END {label}-----");
    let body_end = rest[body_start..].find(&end_marker).ok_or(tr("Bloc PEM incomplet : la ligne « -----END … ----- » manque.", "Incomplete PEM block: the “-----END … -----” line is missing."))?;
    let bytes = super::b64_decode(&rest[body_start..body_start + body_end]).map_err(|e| tf!("Contenu PEM illisible : {e}", "Unreadable PEM content: {e}"))?;
    Ok((label, bytes))
}

/// Lit la clé publique contenue dans le PEM et renvoie son type et les octets utiles à la vérification.
pub fn public_key(text: &str) -> Result<(KeyKind, Vec<u8>), String> {
    let (label, der) = pem_block(text)?;
    if label.contains("PRIVATE") {
        return Err(tr("Ceci est une clé PRIVÉE : ne la collez jamais dans un outil. Utilisez la clé publique (BEGIN PUBLIC KEY) ou le certificat.", "This is a PRIVATE key: never paste it into a tool. Use the public key (BEGIN PUBLIC KEY) or the certificate.").into());
    }
    if label == "RSA PUBLIC KEY" {
        // Format PKCS#1 : c'est déjà l'`RSAPublicKey` attendu.
        return Ok((KeyKind::Rsa, der));
    }
    let parse_spki = |der: &[u8]| -> Result<(KeyKind, Vec<u8>), String> {
        let (_, spki) = SubjectPublicKeyInfo::from_der(der).map_err(|_| tr("Clé publique illisible (structure SubjectPublicKeyInfo invalide).", "Unreadable public key (invalid SubjectPublicKeyInfo structure).").to_string())?;
        let data = spki.subject_public_key.data.to_vec();
        match spki.algorithm.algorithm.to_id_string().as_str() {
            "1.2.840.113549.1.1.1" => Ok((KeyKind::Rsa, data)),
            "1.3.101.112" => Ok((KeyKind::Ed25519, data)),
            "1.2.840.10045.2.1" => {
                let curve = spki.algorithm.parameters.as_ref().and_then(|p| p.as_oid().ok()).map(|o| o.to_id_string()).unwrap_or_default();
                match curve.as_str() {
                    "1.2.840.10045.3.1.7" => Ok((KeyKind::P256, data)),
                    "1.3.132.0.34" => Ok((KeyKind::P384, data)),
                    other => Err(tf!("Courbe elliptique non gérée ({other}) : seules P-256 et P-384 le sont.", "Unsupported elliptic curve ({other}): only P-256 and P-384 are supported.")),
                }
            }
            other => Err(tf!("Type de clé non géré ({other}).", "Unsupported key type ({other}).")),
        }
    };
    if label == "CERTIFICATE" {
        let (_, cert) = X509Certificate::from_der(&der).map_err(|_| tr("Certificat illisible.", "Unreadable certificate.").to_string())?;
        return parse_spki(cert.public_key().raw);
    }
    parse_spki(&der)
}

/// Algorithme `ring` et type de clé exigé pour un algorithme JWT (champ `alg`).
fn algorithm(alg: &str) -> Option<(&'static dyn VerificationAlgorithm, KeyKind)> {
    Some(match alg {
        "RS256" => (&signature::RSA_PKCS1_2048_8192_SHA256, KeyKind::Rsa),
        "RS384" => (&signature::RSA_PKCS1_2048_8192_SHA384, KeyKind::Rsa),
        "RS512" => (&signature::RSA_PKCS1_2048_8192_SHA512, KeyKind::Rsa),
        "PS256" => (&signature::RSA_PSS_2048_8192_SHA256, KeyKind::Rsa),
        "PS384" => (&signature::RSA_PSS_2048_8192_SHA384, KeyKind::Rsa),
        "PS512" => (&signature::RSA_PSS_2048_8192_SHA512, KeyKind::Rsa),
        "ES256" => (&signature::ECDSA_P256_SHA256_FIXED, KeyKind::P256),
        "ES384" => (&signature::ECDSA_P384_SHA384_FIXED, KeyKind::P384),
        "EdDSA" => (&signature::ED25519, KeyKind::Ed25519),
        _ => return None,
    })
}

/// Vrai pour les algorithmes de signature asymétrique que cet outil sait vérifier.
pub fn supports(alg: &str) -> bool {
    algorithm(alg).is_some()
}

/// Vérifie la signature (`signature_b64`, Base64 URL) de `signing_input` (« en-tête.contenu ») avec la clé PEM donnée.
/// Renvoie la phrase de verdict à afficher, ou une erreur si la clé ne convient pas à l'algorithme.
pub fn verify(alg: &str, signing_input: &str, signature_b64: &str, key_text: &str) -> Result<String, String> {
    let (algo, expected) = algorithm(alg).ok_or_else(|| tf!("Algorithme {alg} non géré.", "Algorithm {alg} not supported."))?;
    let (kind, key) = public_key(key_text)?;
    if kind != expected {
        return Err(tf!("Le jeton est signé en {alg}, qui demande une clé {}, mais la clé collée est de type {}.", "The token is signed with {alg}, which needs a {} key, but the pasted key is of type {}.", expected.name(), kind.name()));
    }
    let signature = super::b64_decode(signature_b64).map_err(|e| tf!("Signature illisible : {e}", "Unreadable signature: {e}"))?;
    let public = UnparsedPublicKey::new(algo, &key);
    Ok(match public.verify(signing_input.as_bytes(), &signature) {
        Ok(()) => tf!("VALIDE : la signature {alg} correspond à cette clé publique", "VALID: the {alg} signature matches this public key"),
        Err(_) => tf!(
            "INVALIDE : la signature {alg} ne correspond pas à cette clé (jeton modifié, mauvaise clé, ou clé RSA hors de 2048 à 8192 bits)", "INVALID: the {alg} signature does not match this key (modified token, wrong key, or RSA key outside 2048 to 8192 bits)"
        ),
    })
}
