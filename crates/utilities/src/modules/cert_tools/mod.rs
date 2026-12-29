//! « Outils de certificats » : lit un fichier de certificats (PEM ou DER : certificats, demandes CSR, clés signalées), crée un
//! certificat auto-signé ou une demande de certificat (CSR) avec sa clé privée. Tout se passe sur cette machine ; la clé privée
//! n'est écrite que dans son fichier, jamais affichée ni copiée.

mod make;
mod names;
mod read;
mod view;

#[cfg(test)]
mod fixtures;
#[cfg(test)]
mod tests;

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use multitool_core::i18n::tr;
use multitool_core::tf;
use multitool_core::{Field, Input, Output, Utility, UtilityError, UtilityInfo};
use serde_json::json;

use make::{KeyKind, Params};

pub fn register(registry: &mut multitool_core::Registry) {
    registry.register(Box::new(CertTools));
}

pub struct CertTools;

/// Durée de validité par défaut d'un certificat auto-signé.
const DEFAULT_DAYS: u32 = 365;
const MAX_DAYS: u32 = 3650;

fn bad(message: impl Into<String>) -> UtilityError {
    UtilityError::InvalidInput(message.into())
}

fn now_secs() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

impl Utility for CertTools {
    fn info(&self) -> UtilityInfo {
        UtilityInfo::new(
            "cert_tools",
            tr("Outils de certificats", "Certificate tools"),
            tr(
                "Lit un fichier de certificat (.pem, .crt, .cer, .der, .csr), crée un certificat auto-signé ou une demande de certificat (CSR) avec sa clé privée. La clé privée n'est écrite que dans son fichier.",
                "Reads a certificate file (.pem, .crt, .cer, .der, .csr), creates a self-signed certificate or a certificate request (CSR) with its private key. The private key is only written to its file.",
            ),
            "Texte",
        )
        .order(70)
    }

    fn fields(&self) -> Vec<Field> {
        vec![
            Field::select(
                "mode",
                tr("Que faire ?", "What to do?"),
                &[
                    ("read", tr("Lire un fichier de certificat ou de demande", "Read a certificate or request file")),
                    ("selfsigned", tr("Créer un certificat auto-signé (avec sa clé privée)", "Create a self-signed certificate (with its private key)")),
                    ("csr", tr("Créer une demande de certificat, CSR (avec sa clé privée)", "Create a certificate request, CSR (with its private key)")),
                ],
            )
            .default_value(json!("read")),
            Field::file("file", tr("Lire : fichier .pem, .crt, .cer, .der ou .csr", "Read: .pem, .crt, .cer, .der or .csr file")).optional(),
            Field::textarea("names", tr("Créer : noms du certificat, domaines ou adresses IP (un par ligne ou séparés par des virgules ; le premier sert de nom commun ; « *.exemple.fr » pour tout un domaine)", "Create: names of the certificate, domains or IP addresses (one per line or comma-separated; the first one is the common name; “*.example.com” for a whole domain)"))
                .placeholder(tr("serveur.exemple.fr\n192.168.1.10", "server.example.com\n192.168.1.10"))
                .optional(),
            Field::text("organization", tr("Créer : organisation (facultatif)", "Create: organisation (optional)")).optional().advanced(),
            Field::text("country", tr("Créer : pays en deux lettres, par exemple FR (facultatif)", "Create: two-letter country, for example FR (optional)")).optional().advanced(),
            Field::number("days", tr("Créer un certificat auto-signé : durée de validité en jours (1 à 3650)", "Create a self-signed certificate: validity in days (1 to 3650)")).range(1.0, f64::from(MAX_DAYS)).default_value(json!(DEFAULT_DAYS)).optional(),
            Field::select(
                "key_type",
                tr("Créer : type de clé", "Create: key type"),
                &[
                    ("p256", tr("ECDSA P-256 (par défaut)", "ECDSA P-256 (default)")),
                    ("p384", tr("ECDSA P-384 (clé plus longue)", "ECDSA P-384 (longer key)")),
                    ("ed25519", tr("Ed25519 (récent, souvent refusé par les navigateurs)", "Ed25519 (recent, often refused by browsers)")),
                ],
            )
            .default_value(json!("p256")),
            Field::folder("folder", tr("Créer : dossier où écrire le certificat (ou la demande) et la clé privée", "Create: folder where to write the certificate (or the request) and the private key")).default_value(json!("")).optional(),
            Field::text("file_name", tr("Créer : nom des fichiers, sans extension (facultatif ; sinon le premier nom)", "Create: file name, without extension (optional; otherwise the first name)")).optional().advanced(),
        ]
    }

    fn run(&self, input: &Input) -> Result<Output, UtilityError> {
        match input.string("mode").as_str() {
            "" | "read" => read_file(input),
            "selfsigned" => create(input, true),
            "csr" => create(input, false),
            other => Err(bad(tf!("Mode inconnu : « {other} ».", "Unknown mode: “{other}”."))),
        }
    }
}

fn path_of(input: &Input, id: &str) -> String {
    input.string(id).trim().trim_matches('"').to_string()
}

fn read_file(input: &Input) -> Result<Output, UtilityError> {
    let text = path_of(input, "file");
    if text.is_empty() {
        return Err(bad(tr("Choisissez le fichier à lire.", "Choose the file to read.")));
    }
    let path = Path::new(&text);
    let loaded = read::load(path).map_err(UtilityError::InvalidInput)?;
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    Ok(view::render_read(&loaded, &name, now_secs()))
}

/// Lit les réglages de création, vérifie tout avant de rien écrire.
fn params_of(input: &Input, self_signed: bool) -> Result<(Params, Vec<String>), UtilityError> {
    let (names, converted) = names::parse(&input.string("names")).map_err(UtilityError::InvalidInput)?;
    if names.is_empty() {
        return Err(bad(tr("Écrivez au moins un nom : un nom de domaine (serveur.exemple.fr) ou une adresse IP.", "Write at least one name: a domain name (server.example.com) or an IP address.")));
    }
    let key = KeyKind::from_id(&input.string("key_type")).ok_or_else(|| bad(tr("Type de clé inconnu.", "Unknown key type.")))?;
    let days = match input.number("days") {
        Some(n) if n.is_finite() => n.round() as i64,
        _ => i64::from(DEFAULT_DAYS),
    };
    if self_signed && !(1..=i64::from(MAX_DAYS)).contains(&days) {
        return Err(bad(tf!("La durée de validité doit être comprise entre 1 et {MAX_DAYS} jours.", "The validity must be between 1 and {MAX_DAYS} days.")));
    }
    Ok((Params { names, organization: input.string("organization"), country: input.string("country"), days: days.clamp(1, i64::from(MAX_DAYS)) as u32, key }, converted))
}

fn create(input: &Input, self_signed: bool) -> Result<Output, UtilityError> {
    let (params, converted) = params_of(input, self_signed)?;
    let folder = path_of(input, "folder");
    if folder.is_empty() {
        return Err(bad(tr("Choisissez le dossier où écrire les fichiers.", "Choose the folder where to write the files.")));
    }
    let now = now_secs();
    let made = if self_signed { make::self_signed(&params, now) } else { make::csr(&params) }.map_err(UtilityError::Failed)?;
    let described = verify_made(&made, self_signed, now)?;
    let given = input.string("file_name");
    let stem = names::file_stem(if given.trim().is_empty() { params.names[0].text() } else { given.trim().to_string() }.as_str());
    let (public, key) = make::write_pair(Path::new(&folder), &stem, if self_signed { "crt" } else { "csr" }, &made).map_err(UtilityError::Failed)?;
    Ok(view::render_made(self_signed, described, &public, &key, &made.public_pem, &converted))
}

/// Relit ce qui vient d'être créé et vérifie sa signature : rien n'est écrit si elle ne passe pas.
fn verify_made(made: &make::Made, self_signed: bool, now: i64) -> Result<read::Described, UtilityError> {
    let described = if self_signed { read::describe_cert(&made.public_der, None, now) } else { read::describe_csr(&made.public_der) }.map_err(UtilityError::Failed)?;
    if described.signature_ok != Some(true) {
        return Err(UtilityError::Failed(tr("Le résultat ne passe pas la vérification de sa signature : rien n'a été écrit.", "The result fails the signature check: nothing was written.").into()));
    }
    Ok(described)
}
