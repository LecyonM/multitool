//! Résultats : lecture d'un fichier (tableau « Bloc, Propriété, Valeur ») et compte rendu d'une création.

use std::path::Path;

use multitool_core::i18n::tr;
use multitool_core::tf;
use multitool_core::{Grid, Output};

use super::read::{self, Block, Described, Loaded};
use crate::modules::tls_cert::{date, days_left, expiry_text};

/// Résultat de la lecture d'un fichier.
pub fn render_read(loaded: &Loaded, file_name: &str, now: i64) -> Output {
    let certs: Vec<&Vec<u8>> = loaded.blocks.iter().filter_map(|b| if let Block::Cert(d) = b { Some(d) } else { None }).collect();
    let mut grid = Grid::new(&[tr("Bloc", "Block"), tr("Propriété", "Property"), tr("Valeur", "Value")]);
    let mut notes: Vec<String> = Vec::new();
    let (mut n_cert, mut n_csr, mut n_key, mut n_pub, mut n_other) = (0usize, 0usize, 0usize, 0usize, 0usize);
    let mut first_expiry: Option<i64> = None;
    for block in &loaded.blocks {
        let (label, outcome): (String, Result<Described, String>) = match block {
            Block::Cert(der) => {
                n_cert += 1;
                // Le certificat suivant du fichier est son émetteur probable.
                let issuer = certs.get(n_cert).map(|d| d.as_slice());
                (tf!("Certificat {n_cert}", "Certificate {n_cert}"), read::describe_cert(der, issuer, now))
            }
            Block::Csr(der) => {
                n_csr += 1;
                (tf!("Demande (CSR) {n_csr}", "Request (CSR) {n_csr}"), read::describe_csr(der))
            }
            Block::PrivateKey(pem_label) => {
                n_key += 1;
                let mut d = Described::default();
                d.rows.push((tr("Contenu", "Content").to_string(), tf!("clé privée (« {pem_label} ») : ni lue ni affichée", "private key (“{pem_label}”): neither read nor shown")));
                d.notes.push(tr("ce fichier contient une clé privée : ne l'envoyez à personne, elle doit rester secrète.", "this file holds a private key: send it to no one, it must stay secret.").to_string());
                (tf!("Clé privée {n_key}", "Private key {n_key}"), Ok(d))
            }
            Block::PublicKey => {
                n_pub += 1;
                let mut d = Described::default();
                d.rows.push((tr("Contenu", "Content").to_string(), tr("clé publique seule (pas un certificat)", "public key only (not a certificate)").to_string()));
                (tf!("Clé publique {n_pub}", "Public key {n_pub}"), Ok(d))
            }
            Block::Other(pem_label) => {
                n_other += 1;
                let mut d = Described::default();
                d.rows.push((tr("Contenu", "Content").to_string(), tf!("bloc « {pem_label} » non pris en charge", "block “{pem_label}” not supported")));
                (tf!("Autre bloc {n_other}", "Other block {n_other}"), Ok(d))
            }
        };
        match outcome {
            Ok(d) => {
                if matches!(block, Block::Cert(_)) && first_expiry.is_none() {
                    first_expiry = d.not_after;
                }
                for (property, value) in d.rows {
                    grid.push(vec![label.clone(), property, value]);
                }
                notes.extend(d.notes.into_iter().map(|n| tf!("{label} : {n}", "{label}: {n}")));
            }
            Err(e) => {
                grid.push(vec![label.clone(), tr("Erreur", "Error").to_string(), e.clone()]);
                notes.push(tf!("{label} : {e}", "{label}: {e}"));
            }
        }
    }
    let mut rows = vec![(tr("Fichier", "File").to_string(), file_name.to_string()), (tr("Format", "Format").to_string(), if loaded.pem { "PEM".to_string() } else { "DER".to_string() })];
    rows.push((tr("Contenu", "Content").to_string(), contents(n_cert, n_csr, n_key, n_pub, n_other)));
    if let Some(ts) = first_expiry {
        rows.push((tr("Expiration du premier certificat", "Expiry of the first certificate").to_string(), format!("{} ({})", date(ts), expiry_text(days_left(ts, now)))));
    }
    rows.push((tr("Remarques", "Remarks").to_string(), notes.len().to_string()));
    let mut text = notes.join("\n");
    if loaded.unread > 0 {
        text.push_str(&tf!("\n{} bloc(s) de plus n'ont pas été lus (limite de 200 blocs).", "\n{} more block(s) were not read (limit of 200 blocks).", loaded.unread));
    }
    if !text.is_empty() {
        text.push_str("\n\n");
    }
    text.push_str(tr(
        "Le fichier est seulement lu, sur cette machine. Les clés privées ne sont ni lues ni affichées, seulement signalées.",
        "The file is only read, on this machine. Private keys are neither read nor shown, only reported.",
    ));
    Output::table(rows).with_grid(grid).with_text(text)
}

fn contents(certs: usize, csrs: usize, keys: usize, publics: usize, others: usize) -> String {
    let mut parts = Vec::new();
    if certs > 0 {
        parts.push(tf!("{certs} certificat(s)", "{certs} certificate(s)"));
    }
    if csrs > 0 {
        parts.push(tf!("{csrs} demande(s) de certificat", "{csrs} certificate request(s)"));
    }
    if keys > 0 {
        parts.push(tf!("{keys} clé(s) privée(s)", "{keys} private key(s)"));
    }
    if publics > 0 {
        parts.push(tf!("{publics} clé(s) publique(s)", "{publics} public key(s)"));
    }
    if others > 0 {
        parts.push(tf!("{others} autre(s) bloc(s)", "{others} other block(s)"));
    }
    parts.join(", ")
}

/// Compte rendu d'une création : fichiers écrits, puis description du certificat ou de la demande relu(e).
pub fn render_made(self_signed: bool, described: Described, public_path: &Path, key_path: &Path, public_pem: &str, converted: &[String]) -> Output {
    let operation = if self_signed { tr("Certificat auto-signé créé", "Self-signed certificate created") } else { tr("Demande de certificat (CSR) créée", "Certificate request (CSR) created") };
    let mut rows = vec![
        (tr("Opération", "Operation").to_string(), operation.to_string()),
        (if self_signed { tr("Fichier du certificat", "Certificate file") } else { tr("Fichier de la demande", "Request file") }.to_string(), public_path.display().to_string()),
        (tr("Fichier de la clé privée", "Private key file").to_string(), key_path.display().to_string()),
    ];
    rows.extend(described.rows);
    let mut notes: Vec<String> = described.notes;
    for c in converted {
        notes.push(tf!("nom internationalisé converti : {c}", "internationalised name converted: {c}"));
    }
    let mut text = notes.join("\n");
    if !text.is_empty() {
        text.push_str("\n\n");
    }
    text.push_str(tr(
        "La clé privée est dans son fichier et nulle part ailleurs : elle n'est pas affichée ici (ni gardée dans l'historique). Gardez-la secrète et ne l'envoyez à personne.",
        "The private key is in its file and nowhere else: it is not shown here (nor kept in the history). Keep it secret and send it to no one.",
    ));
    text.push(' ');
    text.push_str(if self_signed {
        tr(
            "Un certificat auto-signé n'est reconnu par un navigateur ou un système qu'une fois ajouté à leurs certificats de confiance.",
            "A self-signed certificate is only recognised by a browser or a system once it has been added to their trusted certificates.",
        )
    } else {
        tr(
            "Envoyez le fichier de la demande (et lui seul) à l'autorité de certification : elle renverra le certificat, à associer à cette clé privée.",
            "Send the request file (and only that) to the certificate authority: it will send back the certificate, to be paired with this private key.",
        )
    });
    Output::table(rows).with_text(text).with_copy(public_pem)
}
